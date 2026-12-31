// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// redeemStorageCredentials persists each secret before acknowledging it. A failed or lost
// acknowledgement is safe: the Controller never hands a delivered offer out again, so the
// operator's request gets no receipt and retries after the offer expires; that new offer's
// keyed replay check in SaveStorageCredential returns the original receipt.
//
// A refused offer belongs to one operator request, not to Core persistence. Log it and keep
// redeeming the rest, so one stale or conflicting offer cannot stop the agent or the commands
// delivered in the same report.
func redeemStorageCredentials(ctx context.Context, s *Store, offers []protocol.StorageCredentialOffer) {
	for _, offer := range offers {
		if err := redeemStorageCredential(ctx, s, offer); err != nil {
			log.Printf("storage credential request %q not redeemed: %v", offer.RequestID, err)
		}
	}
}

func redeemStorageCredential(ctx context.Context, s *Store, offer protocol.StorageCredentialOffer) error {
	if offer.Handle == "" || offer.HostID != s.State.HostID || offer.ClusterID != s.State.ClusterID || offer.RequestID == "" || (offer.RepositoryID == "" && offer.RegistrationRequestID == "") || time.Now().After(offer.ExpiresAt) {
		return errors.New("invalid storage credential offer")
	}
	c, err := client(s.State, true)
	if err != nil {
		return err
	}
	path := "/api/v1/agent/storage/credentials/" + url.PathEscape(offer.Handle)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.State.Controller, "/")+path, nil)
	if err != nil {
		c.CloseIdleConnections()
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		c.CloseIdleConnections()
		return fmt.Errorf("credential handoff failed: %w", withoutRequestURL(err))
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		c.CloseIdleConnections()
		return fmt.Errorf("credential handoff rejected (HTTP %d)", resp.StatusCode)
	}
	var handoff protocol.StorageCredentialHandoff
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&handoff)
	resp.Body.Close()
	c.CloseIdleConnections()
	if err != nil || handoff.Offer != offer {
		return errors.New("invalid storage credential handoff")
	}
	ackPath := path + "/ack"
	receipt, err := saveCredentialHandoff(s, handoff)
	if err != nil {
		// Tell the waiting operator why; the offer is spent, so only the log would otherwise know.
		refusal := protocol.StorageCredentialReceipt{RequestID: offer.RequestID, ClusterID: offer.ClusterID, HostID: offer.HostID, RepositoryID: offer.RepositoryID, RegistrationRequestID: offer.RegistrationRequestID, Status: "failed", Error: err.Error()}
		if c, cerr := client(s.State, true); cerr == nil {
			_ = post(ctx, c, s.State.Controller, ackPath, refusal, &protocol.StorageCredentialReceipt{})
			c.CloseIdleConnections()
		}
		return fmt.Errorf("storage credential persistence failed: %w", err)
	}
	c, err = client(s.State, true)
	if err != nil {
		return err
	}
	err = post(ctx, c, s.State.Controller, ackPath, receipt, &protocol.StorageCredentialReceipt{})
	c.CloseIdleConnections()
	if err != nil {
		return fmt.Errorf("credential receipt acknowledgement failed: %w", withoutRequestURL(err))
	}
	return nil
}

// withoutRequestURL drops the request URL a transport error repeats; it carries the one-shot
// offer handle, which must not reach logs.
func withoutRequestURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// saveCredentialHandoff is the sole transient handoff persistence seam. Backup offers use
// their purpose-bound marker; ordinary storage retains the existing receipt path unchanged.
func saveCredentialHandoff(s *Store, handoff protocol.StorageCredentialHandoff) (protocol.StorageCredentialReceipt, error) {
	if strings.HasPrefix(handoff.Offer.RegistrationRequestID, "backup-credential:") {
		return saveBackupCredential(s, handoff)
	}
	return vmhost.SaveStorageCredential(s.dir, handoff)
}
