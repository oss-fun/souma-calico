// Copyright (c) 2020 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rules

import (
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/ipfw"
)

func (r *DefaultRuleRenderer) MakeNatOutgoingRule(protocol string, action ipfw.Action, ipVersion uint8) ipfw.Rule {
	ipConf := r.ipfwTableConfig(ipVersion)
	allIpfwTableName := ipConf.NameForMainIpfwTable(IpfwTableIDNATOutgoingAllPools)
	masqIpfwTableName := ipConf.NameForMainIpfwTable(IpfwTableIDNATOutgoingMasqPools)

	match := ipfw.Match().
		SourceTable(masqIpfwTableName).
		NotDestTable(allIpfwTableName)

	if protocol != "" {
		match = match.Protocol(protocol)
	}

	// SNAT（MASQUERADE 相当）は送信時（out）の通過でだけ評価する。
	// 受信時に評価されると、ipfw nat は逆変換として動き、送信元は書き換わらない。
	// xmit を使う場合も out が必要（ipfw(8): "So out is required ... whenever xmit is used."）。
	match = match.PacketDirection("out")

	// raw の untracked ポリシーで許可したパケット（Untracked の tag）は変換しない。
	// 本家の NOTRACK のパケットは conntrack の情報を持たず、NAT でも変換されずに通過するため。
	// Untracked の tag は受信時の raw で付き、転送の送信時まで残る（StaticFilterForwardChains では消さない）。
	// ホスト発は raw OUTPUT 相当で付く。
	match = match.NotTagged(r.IpfwTagUntracked)

	if r.Config.IpfwNATOutgoingInterfaceFilter != "" {
		match = match.OutInterface(r.Config.IpfwNATOutgoingInterfaceFilter)
	}

	rule := ipfw.Rule{
		Action: action,
		Match:  match,
	}
	return rule
}

func (r *DefaultRuleRenderer) NATOutgoingChain(natOutgoingActive bool, ipVersion uint8) *ipfw.Chain {
	var rules []ipfw.Rule
	if natOutgoingActive {
		var defaultSnatRule ipfw.Action = ipfw.NatAction{NatNumber: 1}

		rules = []ipfw.Rule{
			r.MakeNatOutgoingRule("", defaultSnatRule, ipVersion),
		}
	}
	result := &ipfw.Chain{
		Name:  ChainNATOutgoing,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed NATOutgoingChain result Organize")
	}
	return result
}

func (r *DefaultRuleRenderer) DNATsToIpfwChains(_ map[string]string) []*ipfw.Chain {
	rules := []ipfw.Rule{}
	results := []*ipfw.Chain{{
		Name:  ChainFIPDnat,
		Rules: rules,
	}}
	for _, v := range results {
		if err := v.Organize(); err != nil {
			log.WithField("err", err).Panic("Failed DNATsToIpfwChains result Organize")
		}
	}
	return results
}

func (r *DefaultRuleRenderer) SNATsToIpfwChains(_ map[string]string) []*ipfw.Chain {
	rules := []ipfw.Rule{}
	results := []*ipfw.Chain{{
		Name:  ChainFIPSnat,
		Rules: rules,
	}}
	for _, v := range results {
		if err := v.Organize(); err != nil {
			log.WithField("err", err).Panic("Failed DNATsToIpfwChains result Organize")
		}
	}
	return results
}

func (r *DefaultRuleRenderer) BlockedCIDRsToIpfwChains(cidrs []string, ipVersion uint8) []*ipfw.Chain {
	rules := []ipfw.Rule{}
	if r.blockCIDRAction != nil {
		sort.Strings(cidrs)
		for _, cidr := range cidrs {
			if strings.Contains(cidr, ":") == (ipVersion == 6) {
				rules = append(rules, ipfw.Rule{
					Match:  ipfw.Match().DestNet(cidr),
					Action: r.blockCIDRAction,
				})
			}
		}
	}
	results := []*ipfw.Chain{{
		Name:  ChainCIDRBlock,
		Rules: rules,
	}}
	for _, v := range results {
		if err := v.Organize(); err != nil {
			log.WithField("err", err).Panic("Failed DNATsToIpfwChains result Organize")
		}
	}
	return results
}
