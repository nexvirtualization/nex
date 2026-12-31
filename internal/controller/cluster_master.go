// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"net/http"
)

func clusterMasterOf(tx *sql.Tx, cluster string) (master string, status int, err error) {
	if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil || master == "" {
		return "", http.StatusNotFound, fmt.Errorf("cluster not found")
	}
	return master, 0, nil
}

func hostKnown(tx *sql.Tx, host string) (status int, err error) {
	var id string
	if err = tx.QueryRow("SELECT id FROM hosts WHERE id=?", host).Scan(&id); err != nil {
		return http.StatusNotFound, fmt.Errorf("host not found")
	}
	return 0, nil
}

func (c *Controller) freshClusterMaster(tx *sql.Tx, cluster, purpose string) (master string, status int, err error) {
	master, status, err = clusterMasterOf(tx, cluster)
	if err != nil {
		return "", status, err
	}
	if err = c.managedHost(tx, cluster, master); err != nil {
		return "", http.StatusConflict, fmt.Errorf("the cluster master must be online and reporting to %s", purpose)
	}
	return master, 0, nil
}
