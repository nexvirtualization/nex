// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "errors"

type ClusterRenameRequest struct {
	ClusterID    string `json:"cluster_id"`
	Name         string `json:"name"`
	ExpectedName string `json:"expected_name"`
}

func (v ClusterRenameRequest) Valid() error {
	if v.ClusterID == "" || !ValidResourceName(v.Name) || !ValidResourceName(v.ExpectedName) {
		return errors.New("cluster name must be 1 to 200 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
	}
	return nil
}
