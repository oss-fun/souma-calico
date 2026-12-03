// Copyright (c) 2020-2022 Tigera, Inc. All rights reserved.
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
	"os/exec"
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/ipfw"
	. "github.com/projectcalico/calico/felix/ipfw"
	"github.com/projectcalico/calico/felix/proto"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
)

func (r *DefaultRuleRenderer) StaticFilterTableChains(ipVersion uint8) (chains []*Chain) {
	chains = append(chains, r.StaticFilterForwardChains()...)
	chains = append(chains, r.StaticFilterInputChains(ipVersion)...)
	chains = append(chains, r.StaticFilterOutputChains(ipVersion)...)
	chains = append(chains, r.stateCheckChain(ChainFilterStateCheck))
	return
}

const (
	ProtoIPIP   = 4
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

func (r *DefaultRuleRenderer) StaticFilterInputChains(ipVersion uint8) []*Chain {
	result := []*Chain{}
	result = append(result,
		r.filterInputChain(ipVersion),
		r.filterWorkloadToHostChain(ipVersion),
		r.failsafeInChain("filter", ipVersion),
	)
	return result
}

func (r *DefaultRuleRenderer) acceptAlreadyAccepted() []Rule {
	return []Rule{
		{
			Match:  Match().Tagged(r.IpfwTagAccept),
			Action: r.filterAllowAction,
		},
	}
}

// ConntrackFlowName は、許可した接続を記録する動的ルールの名前。
// 本家の conntrack（ctstate RELATED,ESTABLISHED）を IPFW の動的ルールで再現するために使う。
//
// IPFW の established は TCP の RST / ACK フラグだけを見る（ipfw(8)）ため、状態の判定には使わない。
// 代わりに次の2つを組み合わせる。
//   - 記録（recordStateRule）: その段階の検査をすべて通過した位置でだけ record-state で記録する。
//     途中のポリシー（pre-DNAT、片方のエンドポイント）で記録すると、後続のポリシーを評価する前に
//     記録済みになり、以後の通信が後続のポリシーを飛ばすため。
//   - 照合（establishedCheckRules）: 各通過の最初の段階の入口で check-state を1回だけ行う（Untracked のパケットは検索しない）。
//     同じ通過の中で同じ名前の check-state は1回しか検索されない（ip_fw_private.h の
//     DYN_LOOKUP_NEEDED）ため、エンドポイントのチェインごとに置いても2つ目以降は働かない。
//     一致すると、記録したルールの動作（Established の tag を付けて戻る）を check-state の位置で実行し、
//     その段階を終える。
//     受信時（in）は M-PREROUTING 相当、ホスト発（out）は F-OUTPUT 相当、
//     転送の送信時（out）は F-FORWARD 相当の入口に置く。F-INPUT 相当は、同じ受信時の通過で
//     M-PREROUTING 相当が付けた Established の tag を見る。
//
// 記録したルールはどの段階のチェインにあっても、動作は「tag を付けて戻る」なので、
// check-state の位置（いずれも call で呼ばれる段階のチェイン）でもその段階を終えるだけになる。
//
// IPFW の動的ルールは、TCP の SYN・FIN・RST に応じて寿命を管理するが、
// conntrack の RELATED・INVALID と同じ判定は提供しない。そのため、RELATED（ICMP エラーなど）の
// 許可と INVALID の破棄は再現しない（制限）。
const ConntrackFlowName = "calico"

// establishedCheckRule は、記録済みの接続（両方向）に一致するかを調べる check-state を返す。
func (r *DefaultRuleRenderer) establishedCheckRule() Rule {
	return Rule{
		Action: CheckStateAction{FlowName: ConntrackFlowName},
	}
}

// stateCheckChain は、check-state だけを持つチェインを返す（ChainFilterStateCheck / ChainMangleStateCheck）。
// 記録済みの接続に一致すると、記録したルールの動作（Established の tag を付けて戻る）がこのチェインの中で
// 実行され、呼び出し元へ戻る。一致しなければ末尾の return で戻る。
func (r *DefaultRuleRenderer) stateCheckChain(name string) *Chain {
	result := &Chain{
		Name:  name,
		Rules: []Rule{r.establishedCheckRule()},
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed stateCheckChain result Organize")
	}
	return result
}

// establishedCheckRules は、段階の入口で記録済みの接続を照合するルールを返す。
//
//   - Untracked のパケット（raw の untracked ポリシーで許可、本家の NOTRACK）は状態を検索しない。
//     本家の NOTRACK は、状態の新規記録だけでなく conntrack の検索の対象からも外すため。
//     check-state 自体には条件を付けられない（条件部分を持たない）ので、check-state だけを持つ
//     チェインを、Untracked でないときにだけ call する。
//   - 一致した場合は Established の tag が付いて戻ってくるので、続けてこの段階を終える。
//     一致しない場合と Untracked の場合は、そのまま後続の検査（ポリシーの評価）へ進む。
func (r *DefaultRuleRenderer) establishedCheckRules(stateCheckChain string) []Rule {
	return []Rule{
		{
			Match:  Match().NotTagged(r.IpfwTagUntracked),
			Action: CallAction{Target: stateCheckChain},
		},
		{
			Match:   Match().Tagged(r.IpfwTagEstablished),
			Action:  ReturnAction{},
			Comment: []string{"Recorded connection"},
		},
	}
}

// recordStateRule は、match に一致したパケットの接続を記録し、Established の tag を付けて戻るルールを返す。
func (r *DefaultRuleRenderer) recordStateRule(match MatchCriteria, comment string) Rule {
	return Rule{
		Match:   match.RecordState(ConntrackFlowName),
		Action:  ReturnTagAction{TagNumber: r.IpfwTagEstablished},
		Comment: []string{comment},
	}
}

// failsafeEndRule は、raw / mangle の段階で failsafe が許可したパケットについて、
// Failsafe の tag を消してその段階を終えるルールを返す。
// 本家の raw / mangle の failsafe は ACCEPT で、その table の処理だけを終える。後続の table
// （filter）の許可にはしないため、tag を消して持ち越さない。
func (r *DefaultRuleRenderer) failsafeEndRule() Rule {
	return Rule{
		Match:   Match().Tagged(r.IpfwTagFailsafe),
		Action:  ReturnUntagAction{TagNumber: r.IpfwTagFailsafe},
		Comment: []string{"End of this stage: failsafe allowed"},
	}
}

// failsafeRecordRule は、filter の段階で failsafe が許可したパケットについて、接続を記録して
// その段階を終えるルールを返す。本家の filter の failsafe も ACCEPT で、conntrack が接続を記録するため、
// 応答（送信元ポートが failsafe のポート）は ESTABLISHED として許可される。
// 1つのルールに tag と untag は同時に付けられないため、Failsafe の tag は消さずに残す。
// 残った tag は、次の通過の最初の段階（raw の PREROUTING / OUTPUT 相当、F-FORWARD 相当）で消す（stageTags）。
func (r *DefaultRuleRenderer) failsafeRecordRule() Rule {
	return r.recordStateRule(Match().Tagged(r.IpfwTagFailsafe), "Record state: failsafe allowed")
}

// stageTags は、移植で追加した段階間の tag（Failsafe・Established）を返す。
// 各通過の最初の段階で、前の通過（転送パケットの受信時など）から残った tag を消すために使う。
// IPFW の tag はパケット（mbuf）に付くため、転送パケットでは受信時に付けた tag が送信時にも残る。
func (r *DefaultRuleRenderer) stageTags() []uint16 {
	return []uint16{
		r.IpfwTagFailsafe,
		r.IpfwTagEstablished,
	}
}

// passStartTags は、受信時とホスト発の通過の最初（raw の PREROUTING / OUTPUT 相当）で消す tag を返す。
// Calico の tag と段階間の tag に加えて、Untracked の tag も消す。
// Untracked は転送の送信時（F-FORWARD 相当）には消さない。受信時の raw で付けた「追跡しない」を
// 送信時の状態の記録まで持ち越すため（本家の NOTRACK が接続の追跡全体に効くのと同じ）。
func (r *DefaultRuleRenderer) passStartTags() []uint16 {
	tags := append(r.allCalicoTags(), r.stageTags()...)
	return append(tags, r.IpfwTagUntracked)
}

// untrackedReturnRule は、raw の untracked ポリシーで許可した（Accept の tag がある）パケットに
// Untracked の tag を付けて raw の段階を終えるルールを返す。
// 本家は raw で NOTRACK と ACCEPT をする。IPFW には NOTRACK がないため、Untracked の tag で
// filter の段階に「状態を記録しない」ことを伝える（filterInputChain、StaticFilterForwardChains）。
func (r *DefaultRuleRenderer) untrackedReturnRule() Rule {
	return Rule{
		Match:   Match().Tagged(r.IpfwTagAccept),
		Action:  ReturnTagAction{TagNumber: r.IpfwTagUntracked},
		Comment: []string{"Untracked policy accepted"},
	}
}

// Forward check chain is to check if a packet belongs to a forwarded traffic or not.
// With kube-proxy running in ipvs mode, both local or forwarded traffic goes through INPUT filter chain.
func (r *DefaultRuleRenderer) StaticFilterInputForwardCheckChain(ipVersion uint8) *Chain {
	var fwRules []Rule
	var portRanges []*proto.PortRange

	// Get ipfwtable name for local host ips.
	nameForIpfwTable := func(id string) string {
		return r.IpfwTableConfigV4.NameForMainIpfwTable(id)
	}
	hostIpfwTable := nameForIpfwTable(IpfwTableIDThisHostIPs)

	fwRules = append(fwRules,
		// If packet belongs to an existing conntrack connection, it does not belong to a forwarded traffic even destination ip is a
		// service ip. This could happen when pod send back response to a local host process accessing a service ip.
		Rule{
			Match:  Match().ConntrackState("established"),
			Action: ReturnAction{},
		},
	)

	// If packet is accessing local host within kubernetes NodePort range, it belongs to a forwarded traffic.
	for _, portSplit := range SplitPortList(portRanges) {
		fwRules = append(fwRules,
			Rule{
				Match: Match().Protocol("tcp").
					DestPortRanges(portSplit).
					DestTable(hostIpfwTable),
				Action:  SkiptoAction{Target: ChainFilterDispatchSetEndPointTag},
				Comment: []string{},
			},
			Rule{
				Match: Match().Protocol("udp").
					DestPortRanges(portSplit).
					DestTable(hostIpfwTable),
				Action:  SkiptoAction{Target: ChainFilterDispatchSetEndPointTag},
				Comment: []string{},
			},
		)
	}

	fwRules = append(fwRules,
		// If packet is accessing non local host ip, it belongs to a forwarded traffic.
		Rule{
			Match:   Match().NotDestTable(hostIpfwTable),
			Action:  CallAction{Target: ChainFilterDispatchSetEndPointTag},
			Comment: []string{},
		},
	)

	result := &Chain{
		Name:  ChainFilterForwardCheck,
		Rules: fwRules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed StaticFilterInputForwardCheckChain result Organize")
	}
	return result
}

// With kube-proxy running in ipvs mode, we categorise traffic going through OUTPUT chain into three classes.
// Class 1. forwarded packet originated from a calico workload or host endpoint --> INPUT filter --> OUTPUT filter
// Class 2. forwarded packet originated from a non calico endpoint              --> INPUT filter --> OUTPUT filter
// Class 3. local process originated packet --> OUTPUT filter
// This function handles traffic in Class 1 and Class 2.
func (r *DefaultRuleRenderer) StaticFilterOutputForwardEndpointMarkChain() *Chain {
	var fwRules []Rule

	fwRules = append(fwRules,
		// Only packets that we know are really being forwarded reach this chain. However, since
		// we're called from the OUTPUT chain, we're forbidden from using the input interface match.
		// Instead, we rely on the INPUT chain to mark the packet with a per-endpoint mark value
		// and do our dispatch on that mark value.  So that we don't touch "Class 2" packets, we
		// mark them with mark pattern IpfwTagNonCaliEndpoint and exclude them here.  This
		// prevents the default drop at the end of the dispatch chain from dropping non-Calico
		// traffic.
		Rule{
			Match:  Match().NotTagged(r.IpfwTagEndpoint),
			Action: CallAction{Target: ChainFilterDispatchFromEndPointTag},
		},
	)

	// The packet may be going to a workload interface.  Send any such packets to the normal,
	// interface-name-based dispatch chains.
	for _, prefix := range r.WorkloadIfacePrefixes {
		log.WithField("ifacePrefix", prefix).Debug("Adding workload match rules")
		ifaceMatch := prefix + "*"
		fwRules = append(fwRules,
			Rule{
				Match:  Match().OutInterface(ifaceMatch),
				Action: CallAction{Target: ChainFilterToWorkloadDispatch},
			},
		)
	}

	fwRules = append(fwRules,
		// The packet may be going to a host endpoint, send it to the host endpoint
		// apply-on-forward dispatch chain. That chain returns any packets that are not going to a
		// known host endpoint for further processing.
		Rule{
			Action: CallAction{Target: ChainFilterDispatchToHostEndpointForward},
		},

		// Before we ACCEPT the packet, clear the per-interface mark bit.  This is required because
		// the packet may get encapsulated and pass through ipfw again.  Since the new encapped
		// packet would inherit the mark bits, it would be (incorrectly) treated as a forwarded
		// packet.
		Rule{
			Action: UntagAction{TagNumber: r.IpfwTagEndpoint},
		},

		// If a packet reaches here, one of the following must be true:
		//
		// - it is going to a workload endpoint and it has passed that endpoint's policy
		// - it is going to a host interface with a Calico host endpoint and it has passed that
		//   endpoint's policy
		// - it is going to a host interface with no Calico host endpoint.
		//
		// In the first two cases, the policy will have set the accept bit in the mark and we "own"
		// the packet so it's right for us to ACCEPT it here (unless configured otherwise).  In
		// the other case, we don't own the packet so we always return it to the OUTPUT chain
		// for further processing.
		Rule{
			Match:   Match().Tagged(r.IpfwTagAccept),
			Action:  r.filterAllowAction,
			Comment: []string{},
		},
	)

	result := &Chain{
		Name:  ChainFilterForwardEndpointTag,
		Rules: fwRules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed StaticFilterOutputForwardEndpointMarkChain result Organize")
	}
	return result
}

func FilterInputChainAllowWG(ipVersion uint8, r Config, allowAction ipfw.Action) []Rule {
	var inputRules []Rule

	return inputRules
}

func (r *DefaultRuleRenderer) filterInputChain(ipVersion uint8) *Chain {
	var inputRules []Rule

	// 記録済みの接続のパケットは許可する。照合は同じ受信時の通過の M-PREROUTING 相当の
	// check-state で済んでいる（同じ名前の check-state は1つの通過で1回しか検索されない）ため、
	// ここではその結果の Established の tag を見る（ConntrackFlowName を参照）。
	inputRules = append(inputRules, Rule{
		Match:   Match().Tagged(r.IpfwTagEstablished),
		Action:  r.filterAllowAction,
		Comment: []string{"Allow packets of recorded connections"},
	})

	inputRules = append(inputRules, FilterInputChainAllowWG(ipVersion, r.Config, r.filterAllowAction)...)

	// Apply our policy to packets coming from workload endpoints.
	for _, prefix := range r.WorkloadIfacePrefixes {
		log.WithField("ifacePrefix", prefix).Debug("Adding workload match rules")
		ifaceMatch := prefix + "*"
		inputRules = append(inputRules, Rule{
			Match:  Match().InInterface(ifaceMatch),
			Action: SkiptoAction{Target: ChainFilterWorkloadToHost},
		})
	}

	// Now we only have ingress host endpoint processing to do.  The ingress host endpoint may
	// have already accepted this packet in the raw or mangle table.  In that case, accept the
	// packet immediately here too.
	//
	// 許可の仕方で、状態を記録するかを分ける（INPUT 相当のすべての許可の経路が、追跡する接続なら
	// 記録を通るようにする）。
	//   - raw の untracked ポリシーで許可（Untracked の tag）: 本家は NOTRACK で追跡しないので、記録せずに戻る。
	//   - mangle の pre-DNAT ポリシーで許可（Accept の tag のみ）: 本家は conntrack が追跡するので、
	//     記録してから戻る。記録しないと、ホストの応答が OUTPUT 相当の check-state に一致せず、
	//     通常の egress ポリシーで拒否され得る。
	inputRules = append(inputRules,
		Rule{
			Match:   Match().Tagged(r.IpfwTagUntracked),
			Action:  r.filterAllowAction,
			Comment: []string{"Allow untracked policy accepted"},
		},
		r.recordStateRule(Match().Tagged(r.IpfwTagAccept), "Record state: pre-DNAT allowed"),
	)

	// Apply host endpoint policy.
	inputRules = append(inputRules, untagRules(append(r.allCalicoTags(), r.IpfwTagFailsafe)...)...)
	inputRules = append(inputRules,
		Rule{
			Action: CallAction{Target: ChainFilterDispatchFromHostEndpoint},
		},
		// failsafe またはホストのポリシーで許可した。INPUT 相当の検査はここまでなので、接続を記録する。
		r.failsafeRecordRule(),
		r.recordStateRule(Match().Tagged(r.IpfwTagAccept), "Record state: host endpoint allowed"),
	)

	result := &Chain{
		Name:  ChainFilterInput,
		Rules: inputRules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed filterInputChain result Organize")
	}
	return result
}

func ICMPv6Filter(action ipfw.Action) []Rule {
	var rules []Rule

	// For IPv6, we need to allow certain ICMP traffic from workloads in order to act
	// as a router.  Note: we do this before the policy chains, so we're bypassing the egress
	// rules for this traffic.  While that might be unexpected, it makes sure that the user
	// doesn't cut off their own connectivity in subtle ways that they shouldn't have to worry
	// about.
	//
	// - 130: multicast listener query.
	// - 131: multicast listener report.
	// - 132: multicast listener done.
	// - 133: router solicitation, which an endpoint uses to request
	//        configuration information rather than waiting for an
	//        unsolicited router advertisement.
	// - 135: neighbor solicitation.
	// - 136: neighbor advertisement.
	for _, _ = range []uint8{130, 131, 132, 133, 135, 136} {
		rules = append(rules, Rule{
			Match: Match().
				Protocol(ProtoICMPv6),
			Action: action,
		})
	}

	return rules
}

func (r *DefaultRuleRenderer) filterWorkloadToHostChain(ipVersion uint8) *Chain {
	var rules []Rule

	if ipVersion == 6 {
		rules = ICMPv6Filter(r.filterAllowAction)
	}

	if r.OpenStackSpecialCasesEnabled {
		log.Info("Adding OpenStack special-case rules.")
		if ipVersion == 4 && r.OpenStackMetadataIP != nil {
			// For OpenStack compatibility, we support a special-case to allow incoming traffic
			// to the OpenStack metadata IP/port.
			// TODO(smc) Long-term, it'd be nice if the OpenStack plugin programmed a policy to
			// do this instead.
			log.WithField("ip", r.OpenStackMetadataIP).Info(
				"OpenStack metadata IP specified, installing special-case rule.")
			rules = append(rules, Rule{
				Match: Match().
					Protocol("tcp").
					DestNet(r.OpenStackMetadataIP.String()).
					DestPorts(r.OpenStackMetadataPort),
				Action: r.filterAllowAction,
			})
		}

		// Again, for OpenStack compatibility, allow certain protocols.
		// TODO(smc) Long-term, it'd be nice if the OpenStack plugin programmed a policy to
		// do this instead.
		dhcpSrcPort := uint16(68)
		dhcpDestPort := uint16(67)
		if ipVersion == 6 {
			dhcpSrcPort = uint16(546)
			dhcpDestPort = uint16(547)
		}
		dnsDestPort := uint16(53)
		rules = append(rules,
			Rule{
				Match: Match().
					Protocol("udp").
					SourcePorts(dhcpSrcPort).
					DestPorts(dhcpDestPort),
				Action: r.filterAllowAction,
			},
			Rule{
				Match: Match().
					Protocol("udp").
					DestPorts(dnsDestPort),
				Action: r.filterAllowAction,
			},
		)
	}

	// Now send traffic to the policy chains to apply the egress policy.
	rules = append(rules, Rule{
		Action: CallAction{Target: ChainFilterFromWorkloadDispatch},
	})

	// If the dispatch chain accepts the packet, it returns to us here.  Apply the configured
	// action.  Note: we may have done work above to allow the packet and then end up dropping
	// it here.  We can't optimize that away because there may be other rules (such as log
	// rules in the policy).
	//
	// 本家と同じく DefaultEndpointToHostAction（既定 DROP）に応じた動作で終える
	// （以前は skipto 65534 を固定で置き、設定に関係なく許可していた）。
	//   DROP   → deny
	//   ACCEPT → allow（INPUT 相当は受信時の最後の段階なので、ここで評価を終えてよい）
	//   RETURN → return。このチェインには cali-F-INPUT（34番の call 先）から skipto で来るため、
	//            return は 34番の call の次へ戻り、INPUT 相当の残り（39番 → 65534 / 65535）で評価を終える。
	for _, action := range r.inputAllowActions {
		rules = append(rules, Rule{
			Action:  action,
			Comment: []string{"Configured DefaultEndpointToHostAction"},
		})
	}

	result := &Chain{
		Name:  ChainFilterWorkloadToHost,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed filterWorkloadToHostChain result Organize")
	}
	return result
}

// failsafeInChain / failsafeOutChain は、host endpoint のチェインから call される。
// 本家の failsafe は ACCEPT で、その table の処理だけを（ポリシーを評価せずに）終える。
// 後続の table の許可にはしない（raw の応答用のルールは、filter で conntrack の状態を確認させる意図）。
// IPFW の allow はその通過の評価全体を終えるため使わず、Failsafe の tag を付けて戻る
// （return tag Failsafe）。呼び出し元の host endpoint のチェインは、続けて
// return tagged Failsafe で戻り（endpointIpfwChain を参照）、その段階のチェインが
// Failsafe の tag を見て段階を終える（raw / mangle は failsafeEndRule で tag を消し、
// filter は failsafeRecordRule で接続を記録する）。Accept の tag は付けないため、
// 後続の段階の許可（acceptAlreadyAccepted など）には持ち越さない。
func (r *DefaultRuleRenderer) failsafeInChain(table string, ipVersion uint8) *Chain {
	rules := []Rule{}

	for _, protoPort := range r.Config.FailsafeInboundHostPorts {
		rule := Rule{
			Match: Match().
				Protocol(protoPort.Protocol).
				DestPorts(protoPort.Port),
			Action: ReturnTagAction{TagNumber: r.IpfwTagFailsafe},
		}

		if protoPort.Net != "" {
			ip, _, err := cnet.ParseCIDROrIP(protoPort.Net)
			if err != nil {
				log.WithError(err).Error("Failed to parse CIDR in inbound failsafe rule. Skipping failsafe rule")
				continue
			}
			if int(ipVersion) == ip.Version() {
				rule.Match = Match().
					Protocol(protoPort.Protocol).
					DestPorts(protoPort.Port).
					SourceNet(protoPort.Net)
			} else {
				continue // don't add the rule
			}
		}
		rules = append(rules, rule)
	}

	if table == "raw" {
		// We're in the raw table, before conntrack, so we need to allow response traffic.
		// Otherwise, it could fall through to some doNotTrack policy and half of the connection
		// would get untracked.  If we ACCEPT here then the traffic falls through to the filter
		// table, where it'll only be accepted if there's a conntrack entry.
		for _, protoPort := range r.Config.FailsafeOutboundHostPorts {
			rule := Rule{
				Match: Match().
					Protocol(protoPort.Protocol).
					SourcePorts(protoPort.Port),
				Action: ReturnTagAction{TagNumber: r.IpfwTagFailsafe},
			}

			if protoPort.Net != "" {
				ip, _, err := cnet.ParseCIDROrIP(protoPort.Net)
				if err != nil {
					log.WithError(err).Error("Failed to parse CIDR in inbound failsafe rule. Skipping failsafe rule")
					continue
				}
				if int(ipVersion) == ip.Version() {
					rule.Match = Match().
						Protocol(protoPort.Protocol).
						SourcePorts(protoPort.Port).
						SourceNet(protoPort.Net)
				} else {
					continue // don't add the rule
				}
			}
			rules = append(rules, rule)
		}
	}

	var cn string
	switch table {
	case "filter":
		cn = ChainFilterFailsafeIn
	case "mangle":
		cn = ChainMangleFailsafeIn
	case "raw":
		cn = ChainRawFailsafeIn
	default:
		log.Panicf("failsafeInChain failed: No such Table: %s", table)
	}

	result := &Chain{
		Name:  cn,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed failsafeInChain result Organize")
	}
	return result
}

func (r *DefaultRuleRenderer) failsafeOutChain(table string, ipVersion uint8) *Chain {
	rules := []Rule{}

	for _, protoPort := range r.Config.FailsafeOutboundHostPorts {
		rule := Rule{
			Match: Match().
				Protocol(protoPort.Protocol).
				DestPorts(protoPort.Port),
			Action: ReturnTagAction{TagNumber: r.IpfwTagFailsafe},
		}

		if protoPort.Net != "" {
			ip, _, err := cnet.ParseCIDROrIP(protoPort.Net)
			if err != nil {
				log.WithError(err).Error("Failed to parse CIDR in outbound failsafe rule. Skipping failsafe rule")
				continue
			}
			if int(ipVersion) == ip.Version() {
				rule.Match = Match().
					Protocol(protoPort.Protocol).
					DestPorts(protoPort.Port).
					DestNet(protoPort.Net)
			} else {
				continue // don't add the rule
			}
		}
		rules = append(rules, rule)
	}

	if table == "raw" {
		// We're in the raw table, before conntrack, so we need to allow response traffic.
		// Otherwise, it could fall through to some doNotTrack policy and half of the connection
		// would get untracked.  If we ACCEPT here then the traffic falls through to the filter
		// table, where it'll only be accepted if there's a conntrack entry.
		for _, protoPort := range r.Config.FailsafeInboundHostPorts {
			rule := Rule{
				Match: Match().
					Protocol(protoPort.Protocol).
					SourcePorts(protoPort.Port),
				Action: ReturnTagAction{TagNumber: r.IpfwTagFailsafe},
			}

			if protoPort.Net != "" {
				ip, _, err := cnet.ParseCIDROrIP(protoPort.Net)
				if err != nil {
					log.WithError(err).Error("Failed to parse CIDR in outbound failsafe rule. Skipping failsafe rule")
					continue
				}
				if int(ipVersion) == ip.Version() {
					rule.Match = Match().
						Protocol(protoPort.Protocol).
						SourcePorts(protoPort.Port).
						DestNet(protoPort.Net)
				} else {
					continue // don't add the rule
				}
			}
			rules = append(rules, rule)
		}
	}

	var cn string
	switch table {
	case "filter":
		cn = ChainFilterFailsafeOut
	case "mangle":
		cn = ChainMangleFailsafeOut
	case "raw":
		cn = ChainRawFailsafeOut
	default:
		log.Panicf("failsafeOutChain failed: No such Table: %s", table)
	}

	result := &Chain{
		Name:  cn,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed failsafeOutChain result Organize")
	}
	return result
}

func (r *DefaultRuleRenderer) StaticFilterForwardChains() []*Chain {
	rules := []Rule{}

	// Rules for filter forward chains dispatches the packet to our dispatch chains if it is going
	// to/from an interface that we're responsible for.  Note: the dispatch chains represent "allow"
	// by returning to this chain for further processing; this is required to handle traffic that
	// is going between endpoints on the same host.  In that case we need to apply the egress policy
	// for one endpoint and the ingress policy for the other.
	//
	// Packets will be accepted if they passed through both workload and host endpoint policy
	// and were returned.

	// Jump to from-host-endpoint dispatch chains.
	// we're clearing all our mark bits to minimise non-determinism caused by rules in other chains.
	// We exclude the accept bit because we use that to communicate from the raw/pre-dnat chains.
	// （本家: ClearMarkAction{allCalicoMarkBits() &^ IptablesMarkAccept}）
	// 受信時の通過で付けた Failsafe / Established の tag も消す（stageTags）。
	rules = append(rules, untagRules(append([]uint16{r.IpfwTagPass, r.IpfwTagScratch0, r.IpfwTagScratch1}, r.stageTags()...)...)...)
	// 記録済みの接続のパケットは、FORWARD 相当の検査をせずに戻る（POSTROUTING 相当へ進む）。
	// 本家は各エンドポイントのチェインの ctstate RELATED,ESTABLISHED → ACCEPT で filter FORWARD を終える。
	// 転送の送信時の通過で最初の check-state なので、ここで検索される（ConntrackFlowName を参照）。
	// Untracked のパケットは検索せず、後続のエンドポイントのポリシーを評価する（establishedCheckRules）。
	rules = append(rules, r.establishedCheckRules(ChainFilterStateCheck)...)
	rules = append(rules,
		Rule{
			// Apply forward policy for the incoming Host endpoint if accept bit is clear which means the packet
			// was not accepted in a previous raw or pre-DNAT chain.
			// （本家: MarkClear(IptablesMarkAccept)）
			Match:  Match().NotTagged(r.IpfwTagAccept),
			Action: CallAction{Target: ChainFilterDispatchFromHostEndPointForward},
		},
	)

	// Jump to workload dispatch chains.
	for _, prefix := range r.WorkloadIfacePrefixes {
		log.WithField("ifacePrefix", prefix).Debug("Adding workload match rules")
		ifaceMatch := prefix + "*"
		rules = append(rules,
			Rule{
				Match:  Match().InInterface(ifaceMatch),
				Action: CallAction{Target: ChainFilterFromWorkloadDispatch},
			},
			Rule{
				Match:  Match().OutInterface(ifaceMatch),
				Action: CallAction{Target: ChainFilterToWorkloadDispatch},
			},
		)
	}

	// Jump to to-host-endpoint dispatch chains.
	rules = append(rules,
		Rule{
			// Apply forward policy for the outgoing host endpoint.
			Action: CallAction{Target: ChainFilterDispatchToHostEndpointForward},
		},
	)

	// Jump to chain for blocking service CIDR loops.
	rules = append(rules,
		Rule{
			Action: CallAction{Target: ChainFilterCIDRBlock},
		},
	)

	// 送信元・宛先のエンドポイントのポリシーをすべて通過して許可された。ここで接続を記録する。
	// 以後の同じ接続（両方向）は、入口の check-state で FORWARD 相当の検査を省く。
	rules = append(rules,
		// raw の untracked ポリシーで許可した転送（Untracked の tag）は、本家と同じく追跡しない。
		r.recordStateRule(Match().Tagged(r.IpfwTagAccept).NotTagged(r.IpfwTagUntracked), "Record state: forward allowed"),
	)

	results := []*Chain{{
		Name:  ChainFilterForward,
		Rules: rules,
	}}
	for _, v := range results {
		if err := v.Organize(); err != nil {
			log.WithField("err", err).Panic("Failed StaticFilterForwardChains result Organize")
		}
	}
	return results
}

// StaticFilterForwardAppendRules returns rules which should be statically appended to the end of the filter
// table's forward chain.
//
// FORWARD 相当の処理は、転送パケットの送信時（out）の通過で評価する区画（40〜49番）に置く。
// 番号は dataplane/freebsd/int_dataplane.go の FOR_OUT_RULE〜FOR_OUT_END の区画と合わせること。
//
// 本家はここで「Accept の印があれば ACCEPT」を置くが、iptables の ACCEPT は filter FORWARD を
// 終えるだけで、その後 POSTROUTING（SNAT）へ進む。IPFW でこの区画（call 40 の呼び出し先）に
// allow や return を置くと、POSTROUTING 相当（47・48）に届かずに評価が終わるため置かない。
// Accept の有無にかかわらず、この後の POSTROUTING 相当へ進む。
func (r *DefaultRuleRenderer) StaticFilterForwardAppendRules() []Rule {
	return []Rule{
		// Set IpfwTagAccept bit here, to indicate to our mangle-POSTROUTING chain that this is
		// forwarded traffic and should not be subject to normal host endpoint policy.
		{
			Number: 46,
			Action: TagAction{TagNumber: r.IpfwTagAccept},
		},
	}
}

func (r *DefaultRuleRenderer) StaticFilterOutputChains(ipVersion uint8) []*Chain {
	result := []*Chain{}
	result = append(result,
		r.filterOutputChain(ipVersion),
		r.failsafeOutChain("filter", ipVersion),
	)

	return result
}

func (r *DefaultRuleRenderer) filterOutputChain(ipVersion uint8) *Chain {
	var rules []Rule

	// 記録済みの接続のパケットは、OUTPUT 相当の検査をせずに戻る。
	// ホスト発の通過で最初の check-state なので、ここで検索される（ConntrackFlowName を参照）。
	// Untracked のパケットは検索しない（establishedCheckRules）。
	rules = append(rules, r.establishedCheckRules(ChainFilterStateCheck)...)

	// Accept immediately if we've already accepted this packet in the raw or mangle table.
	rules = append(rules, r.acceptAlreadyAccepted()...)

	// We don't currently police host -> endpoint according to the endpoint's ingress policy.
	// That decision is based on pragmatism; it's generally very useful to be able to contact
	// any local workload from the host and policing the traffic doesn't really protect
	// against host compromise.  If a host is compromised, then the rules could be removed!
	// However, we do apply policy to workload ingress traffic if it belongs to an IPVS connection.
	for _, prefix := range r.WorkloadIfacePrefixes {
		// If the packet is going to a workload endpoint, apply workload ingress policy if traffic
		// belongs to an IPVS connection and return at the end.
		log.WithField("ifacePrefix", prefix).Debug("Adding workload match rules")
		ifaceMatch := prefix + "*"
		rules = append(rules,
			// if packet goes to a workload endpoint. set return action properly.
			// ホストからワークロードへの接続は記録する。記録しないと、ワークロードからの応答が
			// 受信時の F-INPUT 相当でワークロードの egress ポリシーにかかる（本家は conntrack の
			// ESTABLISHED で許可する）。
			r.recordStateRule(Match().OutInterface(ifaceMatch), "Record state: host to workload"),
		)
	}

	// Apply host endpoint policy to traffic that has not been DNAT'd.  In the DNAT case we
	// can't correctly apply policy here because the packet's OIF is still the OIF from a
	// routing lookup based on the pre-DNAT destination IP; Linux will shortly update it based
	// on the new destination IP, but that hasn't happened yet.  Instead, in the DNAT case, we
	// apply host endpoint in the mangle POSTROUTING chain; see StaticManglePostroutingChain for
	// that.
	rules = append(rules, untagRules(append(r.allCalicoTags(), r.IpfwTagFailsafe)...)...)
	rules = append(rules,
		Rule{
			// 本家: NotConntrackState("DNAT")（DNAT されていない通信だけ）。
			// この移植は宛先 NAT（nat PREROUTING / OUTPUT 相当）を実装していないため、
			// DNAT 状態の接続は存在せず、条件は常に真になる。宛先 NAT を実装する場合は、
			// SNAT の逆変換と区別した DNAT 状態の判定をここに加えること。
			Match:  Match(),
			Action: CallAction{Target: ChainFilterDispatchToHostEndpoint},
		},
		// failsafe またはホストのポリシーで許可した。OUTPUT 相当の検査はここまでなので、接続を記録する。
		r.failsafeRecordRule(),
		r.recordStateRule(Match().Tagged(r.IpfwTagAccept), "Record state: host endpoint allowed"),
	)

	result := &Chain{
		Name:  ChainFilterOutput,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed filterOutputChain result Organize")
	}
	return result
}

// StaticNATTableChains は nat テーブル相当のチェインを返す。
// NAT インスタンスの設定（StaticNATConfig）は、受信時の逆変換ルールより先に
// 済ませる必要があるため、ここでは行わず setUpIpfwNormal() から呼ぶ。
func (r *DefaultRuleRenderer) StaticNATTableChains(ipVersion uint8) (chains []*Chain) {
	chains = append(chains, r.StaticNATPostroutingChains(ipVersion)...)
	return
}

func (r *DefaultRuleRenderer) StaticNATPreroutingChains(ipVersion uint8) []*Chain {
	chains := []*Chain{}
	return chains
}

func (r *DefaultRuleRenderer) StaticNATPostroutingChains(ipVersion uint8) []*Chain {
	rules := []Rule{
		{
			Action: CallAction{Target: ChainNATOutgoing},
		},
	}

	results := []*Chain{{
		Name:  ChainNATPostrouting,
		Rules: rules,
	}}
	for _, v := range results {
		if err := v.Organize(); err != nil {
			log.WithField("err", err).Panic("Failed StaticNATPostroutingChains result Organize")
		}
	}
	return results
}

func (r *DefaultRuleRenderer) StaticNATOutputChains(ipVersion uint8) []*Chain {
	chains := []*Chain{}
	return chains
}

// StaticNATConfig は NAT インスタンス 1 を外向きインターフェース iface で設定する。
//
// iface は IpfwNATOutgoingInterfaceFilter（FELIX_IPFWNATOUTGOINGINTERFACEFILTER）の値で、
// 未設定の場合は driver_freebsd.go がデフォルト経路のインターフェースを自動検出して渡す。
// ipfw nat の "if" には実在するインターフェース名を1つ指定する必要があるため、ワイルドカードは使えない。
func StaticNATConfig(iface string) {
	if iface == "" {
		log.Panic("StaticNATConfig: outgoing interface is empty. " +
			"Set FELIX_IPFWNATOUTGOINGINTERFACEFILTER to the external interface (e.g. em0).")
	}
	nc := NewNatConfig(1).Iface(iface).UnregOnly().Reset()

	// ipfw にはオプションを個別の引数として渡す（1つの文字列にまとめると ipfw が解釈できない）。
	args := strings.Fields(nc.CmdString())
	if out, err := exec.Command("ipfw", args...).CombinedOutput(); err != nil {
		log.WithError(err).WithFields(log.Fields{
			"args":   args,
			"output": string(out),
		}).Panic("StaticNATConfig Failed.")
	}
	log.WithField("iface", iface).Info("Configured ipfw nat 1 for outgoing NAT.")
}

func (r *DefaultRuleRenderer) StaticMangleTableChains(ipVersion uint8) []*Chain {
	var chains []*Chain

	chains = append(chains,
		r.failsafeInChain("mangle", ipVersion),
		r.failsafeOutChain("mangle", ipVersion),
		r.StaticManglePreroutingChain(ipVersion),
		r.StaticManglePostroutingChain(ipVersion),
		r.stateCheckChain(ChainMangleStateCheck),
	)

	return chains
}

func (r *DefaultRuleRenderer) StaticManglePreroutingChain(ipVersion uint8) *Chain {
	rules := []Rule{}

	// ACCEPT or RETURN immediately if packet matches an existing connection.  Note that we also
	// have a rule like this at the start of each pre-endpoint chain; the functional difference
	// with placing this rule here is that it will also apply to packets that may be unrelated
	// to Calico (i.e. not to or from Calico workloads, and not via Calico host endpoints).  We
	// think this is appropriate in the mangle table here - whereas we don't have a rule like
	// this in the filter table - because the mangle table is generally not used (except by us)
	// for dropping packets, so it is very unlikely that we would be circumventing someone
	// else's rule to drop a packet.  (And in that case, the user can configure
	// IpfwMangleAllowAction to be RETURN.)
	//
	// 本家: ctstate RELATED,ESTABLISHED → ACCEPT / RETURN。
	// IPFW の established は TCP の RST / ACK フラグだけを見るため使わず、
	// filter の段階の最後で記録した接続の動的ルール（ConntrackFlowName）と照合する。
	// 受信時の通過で最初の check-state なので、ここで検索される。一致すると、記録したルールの動作
	// （Established の tag を付けて戻る）でこの段階を終え、F-INPUT 相当はその tag で許可する。
	// Untracked のパケットは検索しない（establishedCheckRules）。この後の「raw で許可済み」の
	// ルールで、本家と同じく mangle の段階を終える。
	rules = append(rules, r.establishedCheckRules(ChainMangleStateCheck)...)

	// Or if we've already accepted this packet in the raw table.
	rules = append(rules,
		Rule{
			Match:  Match().Tagged(r.IpfwTagAccept),
			Action: r.mangleAllowAction,
		},
	)

	// Now dispatch to host endpoint chain for the incoming interface.
	rules = append(rules,
		Rule{
			Action: CallAction{Target: ChainMangleDispatchFromHostEndpoint},
		},
		// failsafe で許可した場合は、Failsafe の tag を消して mangle の段階を終える（filter へは持ち越さない）。
		r.failsafeEndRule(),
		// Following that...  If the packet was explicitly allowed by a pre-DNAT policy, it
		// will have MarkAccept set.  If the packet was denied, it will have been dropped
		// already.  If the incoming interface isn't one that we're policing, or the packet
		// isn't governed by any pre-DNAT policy on that interface, it will fall through to
		// here without any Calico bits set.

		// In the MarkAccept case, we ACCEPT or RETURN according to
		// IpfwMangleAllowAction.
		Rule{
			Match:   Match().Tagged(r.IpfwTagAccept),
			Action:  r.mangleAllowAction,
			Comment: []string{},
		},
	)

	result := &Chain{
		Name:  ChainManglePrerouting,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed StaticManglePreroutingChain result Organize")
	}
	return result
}

func (r *DefaultRuleRenderer) StaticManglePostroutingChain(ipVersion uint8) *Chain {
	rules := []Rule{}

	// Note, we use RETURN as the Allow action in this chain, rather than ACCEPT because the
	// mangle table is typically used, if at all, for packet manipulations that might need to
	// apply to our allowed traffic.

	// Allow immediately if IpfwTagAccept is set.  Our filter-FORWARD chain sets this for
	// any packets that reach the end of that chain.  The principle is that we don't want to
	// apply normal host endpoint policy to forwarded traffic.
	rules = append(rules, Rule{
		Match:  Match().Tagged(r.IpfwTagAccept),
		Action: ReturnAction{},
	})

	// At this point we know that the packet is not forwarded, so it must be originated by a
	// host-based process or host-networked pod.

	// The similar sequence in filterOutputChain has rules here to allow IPIP and VXLAN traffic.
	// We don't need those rules here because the encapsulated traffic won't match `--ctstate
	// DNAT` and so we won't try applying HEP policy to it anyway.

	// The similar sequence in filterOutputChain has rules here to detect traffic to local
	// workloads, and to return early in that case.  We don't need those rules here because
	// ChainDispatchToHostEndpoint also checks for traffic to a local workload, and avoids
	// applying any host endpoint policy in that case.  Search for "Skip egress WHEP" in
	// dispatch.go, to see that.

	// Apply host endpoint policy to non-forwarded traffic that has been DNAT'd.  We do this
	// here, rather than in filter-OUTPUT, because Linux is weird: when a host-originated packet
	// is DNAT'd (typically in nat-OUTPUT), its destination IP is changed immediately, but Linux
	// does not recalculate the outgoing interface (OIF) until AFTER the filter-OUTPUT chain.
	// The OIF has been recalculated by the time we hit THIS chain (mangle-POSTROUTING), so we
	// can reliably apply host endpoint policy here.
	//
	// 本家: ConntrackState("DNAT") のときだけ ChainMangleDispatchToHostEndpoint を呼ぶ。
	// 以前は IPFW の established（TCP の RST / ACK フラグ）に置き換えていたが、DNAT 状態とは別物である。
	// この移植は宛先 NAT を実装していないため DNAT 状態の接続は存在せず、本家の条件は常に偽になる。
	// そのため呼び出しを置かない。宛先 NAT を実装する場合は、SNAT の逆変換と区別した
	// DNAT 状態の判定を設計してから、ここに呼び出しを加えること。
	rules = append(rules, untagRules(r.allCalicoTags()...)...)
	rules = append(rules,
		Rule{
			Match:   Match().Tagged(r.IpfwTagAccept),
			Action:  ReturnAction{},
			Comment: []string{},
		},
	)

	result := &Chain{
		Name:  ChainManglePostrouting,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed StaticManglePostroutingChain result Organize")
	}
	return result
}

func (r *DefaultRuleRenderer) StaticRawTableChains(ipVersion uint8) []*Chain {
	return []*Chain{
		r.failsafeInChain("raw", ipVersion),
		r.failsafeOutChain("raw", ipVersion),
		r.StaticRawPreroutingChain(ipVersion),
		r.StaticRawOutputChain(0),
	}
}

func (r *DefaultRuleRenderer) StaticRawPreroutingChain(ipVersion uint8) *Chain {
	rules := []Rule{}

	// For safety, clear all our mark bits before we start.  (We could be in append mode and
	// another process' rules could have left the mark bit set.)
	// 受信時の通過の最初の段階なので、移植で追加した段階間の tag も消す（stageTags）。
	rules = append(rules, untagRules(r.passStartTags()...)...)

	// Set a mark on the packet if it's from a workload interface.
	tagFromWorkload := r.IpfwTagScratch0
	for _, ifacePrefix := range r.WorkloadIfacePrefixes {
		rules = append(rules, Rule{
			Match:  Match().InInterface(ifacePrefix + "*"),
			Action: TagAction{TagNumber: tagFromWorkload},
		})
	}

	// Apply strict RPF check to packets from workload interfaces.  This prevents
	// workloads from spoofing their IPs.
	//
	// 本家: ワークロード由来のパケットを cali-rpf-skip に送り、そこで除外されなければ
	// rpfilter で検査して破棄する。IPFW では verrevpath で同じ検査をする。
	// cali-R-rpf-skip は、除外対象（IF と送信元プレフィックスの組）に一致したパケットに
	// tagRPFSkip を付けて戻る（RPFSkipChain を参照）。判定後は tagRPFSkip を消す。
	// OpenStack の DHCP の特例（送信元 0.0.0.0）と WireGuard の mark は、この移植では扱わない。
	tagRPFSkip := r.IpfwTagScratch1
	rules = append(rules,
		Rule{
			Match:  Match().Tagged(tagFromWorkload),
			Action: CallAction{Target: ChainRawRpfSkip},
		},
		Rule{
			Match:   Match().Tagged(tagFromWorkload).NotTagged(tagRPFSkip).NotVerrevpath(),
			Action:  r.IpfwFilterDenyAction(),
			Comment: []string{"Drop workload traffic that fails the RPF check"},
		},
		Rule{
			Action: UntagAction{TagNumber: tagRPFSkip},
		},
	)

	rules = append(rules,
		// Send non-workload traffic to the untracked policy chains.
		Rule{Match: Match().NotTagged(tagFromWorkload),
			Action: CallAction{Target: ChainRawDispatchFromHostEndpoint}},
		// failsafe で許可した場合は、Failsafe の tag を消して raw の段階を終える。
		// 本家の raw の failsafe（応答用の送信元ポートのルールを含む）は raw の ACCEPT だけで、
		// mark を付けない。filter で接続の状態とポリシーを確認させるため、許可を持ち越さない。
		r.failsafeEndRule(),
		// Then, if the packet was marked as allowed, accept it.  Packets also return here
		// without the mark bit set if the interface wasn't one that we're policing.  We
		// let those packets fall through to the user's policy.
		// raw の ACCEPT は raw の処理だけを終える（mangle・逆変換 NAT・filter は続く）。
		// Accept の tag は後続の段階（M-PREROUTING / F-INPUT）が参照する。
		// 本家はここで NOTRACK も付け、接続を追跡しない。IPFW では Untracked の tag を付けて、
		// filter の段階が状態を記録しないようにする（untrackedReturnRule）。
		r.untrackedReturnRule(),
	)

	result := &Chain{
		Name:  ChainRawPrerouting,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed StaticRawPreroutingChain result Organize")
	}
	return result
}

// RPFSkipChain は、RPF の検査を除外するパケットを判定する raw のチェイン（cali-R-rpf-skip）を返す。
//
// 本家の updateRPFSkipChain() と同じく、allowSpoofedSourcePrefixes を持つワークロードについて、
// 「そのインターフェースから到着し、かつ許可された送信元プレフィックスに一致する」パケットだけを除外する。
// 本家は除外対象を raw で ACCEPT するが、IPFW の allow は評価全体を終えるため使わず、
// RPF を飛ばす印（Scratch1 の tag）を付けて戻る。印は StaticRawPreroutingChain の
// RPF 検査で参照し、検査の直後に消す。
// spoofConfig は「インターフェース名 → 許可する送信元プレフィックス」。
func (r *DefaultRuleRenderer) RPFSkipChain(spoofConfig map[string][]string) *Chain {
	ifaceNames := make([]string, 0, len(spoofConfig))
	for ifaceName := range spoofConfig {
		ifaceNames = append(ifaceNames, ifaceName)
	}
	// map の順序は毎回変わるため、ルールの並びが変わって再反映されないよう並べ替える。
	sort.Strings(ifaceNames)

	rules := []Rule{}
	for _, ifaceName := range ifaceNames {
		for _, prefix := range spoofConfig[ifaceName] {
			rules = append(rules, Rule{
				Match:  Match().SourceNet(prefix).DestNet("any").InInterface(ifaceName),
				Action: ReturnTagAction{TagNumber: r.IpfwTagScratch1},
			})
		}
	}

	result := &Chain{
		Name:  ChainRawRpfSkip,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed RPFSkipChain result Organize")
	}
	return result
}

// allCalicoTags は、本家の allCalicoMarkBits() が返す4種類
// （Accept・Pass・Scratch0・Scratch1）に対応する tag を返す。
// IPFW の tag はビットではなく番号なので、OR でまとめずに個別に扱う。
// 移植で追加する tag（Endpoint など）は含めない。
func (r *DefaultRuleRenderer) allCalicoTags() []uint16 {
	return []uint16{
		r.IpfwTagAccept,
		r.IpfwTagPass,
		r.IpfwTagScratch0,
		r.IpfwTagScratch1,
	}
}

// untagRules は tags をそれぞれ消すルールを返す。
// ipfw の untag は1つの番号しか取れないため、tag ごとに1ルールにする。
// 本家 iptables の ClearMarkAction{Mark: A | B | ...} に相当する。
func untagRules(tags ...uint16) []Rule {
	rules := make([]Rule, 0, len(tags))
	for _, t := range tags {
		rules = append(rules, Rule{Action: UntagAction{TagNumber: t}})
	}
	return rules
}

func (r *DefaultRuleRenderer) StaticRawOutputChain(tcBypassTag uint16) *Chain {
	// For safety, clear all our mark bits before we start.  (We could be in
	// append mode and another process' rules could have left the mark bit set.)
	// ホスト発の通過の最初の段階なので、移植で追加した段階間の tag も消す（stageTags）。
	rules := untagRules(r.passStartTags()...)
	rules = append(rules, []Rule{
		// Then, jump to the untracked policy chains.
		{Action: CallAction{Target: ChainRawDispatchToHostEndpoint}},
		// failsafe で許可した場合は、Failsafe の tag を消して raw の段階を終える（filter へは持ち越さない）。
		r.failsafeEndRule(),
		// Then, if the packet was marked as allowed, accept it.  Packets also
		// return here without the mark bit set if the interface wasn't one that
		// we're policing.
	}...)
	// raw の ACCEPT は raw の処理だけを終える（filter OUTPUT・POSTROUTING 相当の SNAT は続く）。
	// 本家と同じく追跡しない接続なので、Untracked の tag も付ける（untrackedReturnRule）。
	if tcBypassTag == 0 {
		rules = append(rules, r.untrackedReturnRule())
	} else {
		rules = append(rules, []Rule{
			{Match: Match().Tagged(r.IpfwTagAccept),
				Action: TagAction{TagNumber: tcBypassTag}},
			{Match: Match().Tagged(tcBypassTag),
				Action: ReturnAction{}},
		}...)
	}
	result := &Chain{
		Name:  ChainRawOutput,
		Rules: rules,
	}
	if err := result.Organize(); err != nil {
		log.WithField("err", err).Panic("Failed StaticRawOutputChain result Organize")
	}
	return result
}
