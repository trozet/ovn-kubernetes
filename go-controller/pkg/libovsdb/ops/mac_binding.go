// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"context"
	"errors"
	"fmt"
	"strings"

	libovsdbclient "github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/config"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/nbdb"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/types"
)

// IsMacBindingControllerOwned reports whether a static MAC binding for ip on
// the given logical port is one the node MAC binding controller manages: any
// binding on a gateway router external port other than the gateway's own
// masquerade IPs. The controller may reap any such binding it does not
// currently recognize, and CreateOrUpdateStaticMacBinding rejects any other
// component writing one there. This goes away with the MACBindingController
// (hopefully soon) or when ExternalIDs are supported on the Static_Mac_Binding
// table.
func IsMacBindingControllerOwned(port, ip string) bool {
	return strings.HasPrefix(port, types.GWRouterToExtSwitchPrefix) &&
		!config.IsGatewayStaticMACBindingIP(ip)
}

// getStaticMACBinding uses the schema index on (logical_port, ip). The MAC
// binding controller also indexes logical_port to list neighbors. A miss for
// one IP must leave the other neighbors on that port alone.
func getStaticMACBinding(nbClient libovsdbclient.Client, binding *nbdb.StaticMACBinding) (*nbdb.StaticMACBinding, error) {
	ctx, cancel := context.WithTimeout(context.Background(), config.Default.OVSDBTxnTimeout)
	defer cancel()
	key := &nbdb.StaticMACBinding{UUID: binding.UUID, LogicalPort: binding.LogicalPort, IP: binding.IP}
	err := nbClient.Get(ctx, key)
	return key, err
}

// CreateOrUpdateStaticMacBinding creates or updates the provided static MAC bindings.
func CreateOrUpdateStaticMacBinding(nbClient libovsdbclient.Client, smbs ...*nbdb.StaticMACBinding) error {
	var ops []ovsdb.Operation
	for _, binding := range smbs {
		if IsMacBindingControllerOwned(binding.LogicalPort, binding.IP) {
			return fmt.Errorf("program error: static MAC binding for IP %q on gateway port %q should be managed by the MAC binding controller",
				binding.IP, binding.LogicalPort)
		}
		existing, err := getStaticMACBinding(nbClient, binding)
		var bindingOps []ovsdb.Operation
		switch {
		case errors.Is(err, libovsdbclient.ErrNotFound):
			if binding.UUID == "" {
				binding.UUID = buildNamedUUID()
			}
			bindingOps, err = nbClient.Create(binding)
		case err == nil:
			binding.UUID = existing.UUID
			bindingOps, err = nbClient.Where(&nbdb.StaticMACBinding{UUID: existing.UUID}).Update(binding)
		}
		if err != nil {
			return err
		}
		ops = append(ops, bindingOps...)
	}
	_, err := TransactAndCheckAndSetUUIDs(nbClient, smbs, ops)
	return err
}

// DeleteStaticMacBindings deletes the provided static MAC bindings.
func DeleteStaticMacBindings(nbClient libovsdbclient.Client, smbs ...*nbdb.StaticMACBinding) error {
	var ops []ovsdb.Operation
	for _, binding := range smbs {
		existing, err := getStaticMACBinding(nbClient, binding)
		if errors.Is(err, libovsdbclient.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		binding.UUID = existing.UUID
		bindingOps, err := nbClient.Where(&nbdb.StaticMACBinding{UUID: existing.UUID}).Delete()
		if err != nil {
			return err
		}
		ops = append(ops, bindingOps...)
	}
	_, err := TransactAndCheck(nbClient, ops)
	return err
}

type staticMACBindingPredicate func(*nbdb.StaticMACBinding) bool

// DeleteStaticMACBindingWithPredicateOps returns ops to delete Static MAC entries matching the predicate
func DeleteStaticMACBindingWithPredicateOps(nbClient libovsdbclient.Client, ops []ovsdb.Operation, p staticMACBindingPredicate) ([]ovsdb.Operation, error) {
	found := []*nbdb.StaticMACBinding{}
	opModel := operationModel{
		ModelPredicate: p,
		ExistingResult: &found,
		ErrNotFound:    false,
		BulkOp:         false,
	}

	m := newModelClient(nbClient)
	return m.DeleteOps(ops, opModel)
}

// DeleteStaticMACBindingWithPredicate deletes a Static MAC entry for a logical port from the cache
func DeleteStaticMACBindingWithPredicate(nbClient libovsdbclient.Client, p staticMACBindingPredicate) error {
	ops, err := DeleteStaticMACBindingWithPredicateOps(nbClient, nil, p)
	if err != nil {
		return err
	}
	_, err = TransactAndCheck(nbClient, ops)
	return err
}
