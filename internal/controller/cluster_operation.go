// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// clusterPromotionConflicts are Core refusals that arrive as a failed cluster-promote operation
// because membership or the confirmed fence-host set changed since the operator acted.
var clusterPromotionConflicts = []string{
	"cluster membership changed since this request was composed; review the cluster and try again",
	"cluster membership is unavailable",
	"this promotion no longer needs to power off any host; review the cluster and try again",
}

const clusterPromotionFenceMismatch = "; confirm the hosts this cluster reports and try again"

func isClusterPromotionConflict(status, err string) bool {
	if status != "failed" {
		return false
	}
	if slices.Contains(clusterPromotionConflicts, err) {
		return true
	}
	return strings.HasPrefix(err, "this promotion must power off ") && strings.HasSuffix(err, clusterPromotionFenceMismatch)
}

func lastClusterOperation(tx *sql.Tx, cluster, kind, defaultAction string) (*clusterTransferOperation, error) {
	rows, err := tx.Query("SELECT r.payload,o.id,o.status,o.error FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind=? AND r.cluster_id=? AND json_extract(r.payload,'$.cluster_id')=r.cluster_id ORDER BY o.rowid", kind, cluster)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out *clusterTransferOperation
	for rows.Next() {
		var raw string
		var v clusterTransferOperation
		if err = rows.Scan(&raw, &v.OperationID, &v.Status, &v.Error); err != nil {
			return nil, err
		}
		v.Action = defaultAction
		if kind == "cluster-transfer" {
			var payload clusterTransferPayload
			if json.Unmarshal([]byte(raw), &payload) == nil && payload.Action != "" {
				v.Action = payload.Action
			}
		}
		switch kind {
		case "cluster-transfer":
			if v.Status == "failed" {
				v.Conflict = slices.Contains(clusterTransferConflicts, v.Error) || strings.HasSuffix(v.Error, clusterEjectForwardOnly)
				v.Retryable = v.Error == clusterAuthorityFrozen
			}
			if v.Status == "succeeded" {
				v.Reason, v.Error = v.Error, ""
			}
		case "cluster-promote":
			v.Conflict = isClusterPromotionConflict(v.Status, v.Error)
		}
		found := v
		out = &found
	}
	return out, rows.Err()
}

func lastClusterTransferOperation(tx *sql.Tx, cluster string) (*clusterTransferOperation, error) {
	return lastClusterOperation(tx, cluster, "cluster-transfer", "")
}

func lastClusterPromotionOperation(tx *sql.Tx, cluster string) (*clusterTransferOperation, error) {
	return lastClusterOperation(tx, cluster, "cluster-promote", "promote")
}
