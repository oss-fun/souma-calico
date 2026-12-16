// Copyright (c) 2020-2023 Tigera, Inc. All rights reserved.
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
	"net"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/projectcalico/api/pkg/lib/numorstring"

	"github.com/projectcalico/calico/felix/config"
	"github.com/projectcalico/calico/felix/ipfwtable"
	"github.com/projectcalico/calico/felix/ipfw"
	"github.com/projectcalico/calico/felix/proto"
)

const (
	// ChainNamePrefix is a prefix used for all our ipfw chain names.  We include a '-' at
	// the end to reduce clashes with other apps.  Our OpenStack DHCP agent uses prefix
	// 'calico-dhcp-', for example.
	ChainNamePrefix = "cali-"
	// IpfwTableNamePrefix: similarly for IP sets, we use the following prefix; the IP sets layer
	// adds its own "-" so it isn't included here.
	IpfwTableNamePrefix = ipfwtable.IpfwTableNamePrefix

	ChainFilterInput   = ChainNamePrefix + "F-INPUT"
	ChainFilterForward = ChainNamePrefix + "F-FORWARD"
	ChainFilterOutput  = ChainNamePrefix + "F-OUTPUT"

	ChainRawPrerouting         = ChainNamePrefix + "R-PREROUTING"
	ChainRawOutput             = ChainNamePrefix + "R-OUTPUT"
	ChainRawUntrackedFlows     = ChainNamePrefix + "R-untracked-flows"
	ChainRawBPFUntrackedPolicy = ChainNamePrefix + "R-untracked-policy"

	ChainFailsafeIn        = ChainNamePrefix + "failsafe-in"
	ChainFilterFailsafeIn  = ChainNamePrefix + "F-" + "failsafe-in"
	ChainMangleFailsafeIn  = ChainNamePrefix + "M-" + "failsafe-in"
	ChainRawFailsafeIn     = ChainNamePrefix + "R-" + "failsafe-in"
	ChainFailsafeOut       = ChainNamePrefix + "failsafe-out"
	ChainFilterFailsafeOut = ChainNamePrefix + "F-" + "failsafe-out"
	ChainMangleFailsafeOut = ChainNamePrefix + "M-" + "failsafe-out"
	ChainRawFailsafeOut    = ChainNamePrefix + "R-" + "failsafe-out"

	ChainNATPrerouting  = ChainNamePrefix + "N-" + "PREROUTING"
	ChainNATPostrouting = ChainNamePrefix + "N-" + "POSTROUTING"
	ChainNATOutput      = ChainNamePrefix + "N-" + "OUTPUT"
	ChainNATOutgoing    = ChainNamePrefix + "N-" + "nat-outgoing"

	ChainManglePrerouting  = ChainNamePrefix + "M-PREROUTING"
	ChainManglePostrouting = ChainNamePrefix + "M-POSTROUTING"

	IpfwTableIDNATOutgoingAllPools  = "all-ipam-pools"
	IpfwTableIDNATOutgoingMasqPools = "masq-ipam-pools"

	IpfwTableIDAllHostNets        = "all-hosts-net"
	IpfwTableDAllVXLANSourceNets = "all-vxlan-net"
	IpfwTableIDThisHostIPs        = "this-host"

	ChainFIPDnat = ChainNamePrefix + "fip-dnat"
	ChainFIPSnat = ChainNamePrefix + "fip-snat"

	ChainCIDRBlock       = ChainNamePrefix + "cidr-block"
	ChainFilterCIDRBlock = ChainNamePrefix + "F-" + "cidr-block"

	PolicyInboundPfx   PolicyChainNamePrefix  = ChainNamePrefix + "pi-"
	PolicyOutboundPfx  PolicyChainNamePrefix  = ChainNamePrefix + "po-"
	ProfileInboundPfx  ProfileChainNamePrefix = ChainNamePrefix + "pri-"
	ProfileOutboundPfx ProfileChainNamePrefix = ChainNamePrefix + "pro-"

	PolicyGroupInboundPrefix  string = ChainNamePrefix + "gi-"
	PolicyGroupOutboundPrefix string = ChainNamePrefix + "go-"

	ChainWorkloadToHost             = ChainNamePrefix + "wl-to-host"
	ChainFilterWorkloadToHost       = ChainNamePrefix + "F-" + "wl-to-host"
	ChainFromWorkloadDispatch       = ChainNamePrefix + "from-wl-dispatch"
	ChainFilterFromWorkloadDispatch = ChainNamePrefix + "F-" + "from-wl-dispatch"
	ChainToWorkloadDispatch         = ChainNamePrefix + "to-wl-dispatch"
	ChainFilterToWorkloadDispatch   = ChainNamePrefix + "F-" + "to-wl-dispatch"

	ChainDispatchToHostEndpoint                = ChainNamePrefix + "to-host-endpoint"
	ChainFilterDispatchToHostEndpoint          = ChainNamePrefix + "F-" + "to-host-endpoint"
	ChainMangleDispatchToHostEndpoint          = ChainNamePrefix + "M-" + "to-host-endpoint"
	ChainRawDispatchToHostEndpoint             = ChainNamePrefix + "R-" + "to-host-endpoint"
	ChainDispatchFromHostEndpoint              = ChainNamePrefix + "from-host-endpoint"
	ChainFilterDispatchFromHostEndpoint        = ChainNamePrefix + "F-" + "from-host-endpoint"
	ChainMangleDispatchFromHostEndpoint        = ChainNamePrefix + "M-" + "from-host-endpoint"
	ChainRawDispatchFromHostEndpoint           = ChainNamePrefix + "R-" + "from-host-endpoint"
	ChainDispatchToHostEndpointForward         = ChainNamePrefix + "to-hep-forward"
	ChainFilterDispatchToHostEndpointForward   = ChainNamePrefix + "F-" + "to-hep-forward"
	ChainDispatchFromHostEndPointForward       = ChainNamePrefix + "from-hep-forward"
	ChainFilterDispatchFromHostEndPointForward = ChainNamePrefix + "F-" + "from-hep-forward"
	ChainDispatchSetEndPointTag                = ChainNamePrefix + "set-endpoint-tag"
	ChainFilterDispatchSetEndPointTag          = ChainNamePrefix + "F-" + "set-endpoint-tag"
	ChainDispatchFromEndPointTag               = ChainNamePrefix + "from-endpoint-tag"
	ChainFilterDispatchFromEndPointTag         = ChainNamePrefix + "F-" + "from-endpoint-tag"

	ChainForwardCheck        = ChainNamePrefix + "forward-check"
	ChainFilterForwardCheck  = ChainNamePrefix + "F-" + "forward-check"
	ChainForwardEndpointTag = ChainNamePrefix + "forward-endpoint-tag"
	ChainFilterForwardEndpointTag = ChainNamePrefix + "F-" + "forward-endpoint-tag"

	ChainRpfSkip = ChainNamePrefix + "rpf-skip"
	ChainRawRpfSkip = ChainNamePrefix + "R-" + "rpf-skip"

	// check-state だけを持つチェイン（移植で追加）。Untracked のパケットに状態の検索をさせないよう、
	// 段階のチェインから「not tagged Untracked」の条件で call する（static.go の establishedCheckRules）。
	ChainFilterStateCheck = ChainNamePrefix + "F-" + "state-check"
	ChainMangleStateCheck = ChainNamePrefix + "M-" + "state-check"

	WorkloadToEndpointPfx   = ChainNamePrefix + "tw-"
	WorkloadPfxSpecialAllow = "ALLOW"
	WorkloadFromEndpointPfx = ChainNamePrefix + "fw-"

	SetEndPointTagPfx = ChainNamePrefix + "sm-"

	HostToEndpointPfx          = ChainNamePrefix + "th-"
	HostFromEndpointPfx        = ChainNamePrefix + "fh-"
	HostToEndpointForwardPfx   = ChainNamePrefix + "thfw-"
	HostFromEndpointForwardPfx = ChainNamePrefix + "fhfw-"

	RPFChain = ChainNamePrefix + "rpf"

	RuleHashPrefix = "cali:"

	// HistoricNATRuleInsertRegex is a regex pattern to match to match
	// special-case rules inserted by old versions of felix.  Specifically,
	// Python felix used to insert a masquerade rule directly into the
	// POSTROUTING chain.
	//
	// Note: this regex depends on the output format of ipfw-save so,
	// where possible, it's best to match only on part of the rule that
	// we're sure can't change (such as the ipfw-table name in the masquerade
	// rule).
	HistoricInsertedNATRuleRegex = `-A POSTROUTING .* felix-masq-ipam-pools .*|` +
		`-A POSTROUTING -o tunl0 -m addrtype ! --src-type LOCAL --limit-iface-out -m addrtype --src-type LOCAL -j MASQUERADE`

	KubeProxyInsertRuleRegex = `-j KUBE-[a-zA-Z0-9-]*SERVICES|-j KUBE-FORWARD`
)

var defaultChain = map[string]int{
	// INPUT
	ChainRawPrerouting:                  100,
	ChainRawDispatchFromHostEndpoint:    200,
	ChainManglePrerouting:               300,
	ChainMangleDispatchFromHostEndpoint: 400,
	ChainFilterInput:                    500,
	ChainFilterWorkloadToHost:           600,
	ChainFilterFromWorkloadDispatch:     700,
	ChainFilterDispatchFromHostEndpoint: 800,
	// OUTPUT
	ChainRawOutput:                    900,
	ChainRawDispatchToHostEndpoint:    1000,
	ChainFilterOutput:                 1100,
	ChainFilterDispatchToHostEndpoint: 1200,
	ChainManglePostrouting:            1300,
	ChainMangleDispatchToHostEndpoint: 1400,
	ChainNATPostrouting:               1500,
	ChainNATOutgoing:                  1600,
	//FORWARD
	ChainFilterForward:                         1700,
	ChainFilterDispatchFromHostEndPointForward: 1800,
	ChainFilterToWorkloadDispatch:              1900,
	ChainFilterDispatchToHostEndpointForward:   2000,
	ChainFilterCIDRBlock:                       2100,
}

func InitChainNameToChain() {
	for name, num := range defaultChain {
		c := &ipfw.Chain {
			Number: uint16(num),
			Name: name,
		}
		ipfw.ChainNameToChain[name] = c
	}
}

type PolicyDirection string

const (
	PolicyDirectionInbound  PolicyDirection = "inbound"  // AKA ingress
	PolicyDirectionOutbound PolicyDirection = "outbound" // AKA egress
)

// Typedefs to prevent accidentally passing the wrong prefix to the Policy/ProfileChainName()
type (
	PolicyChainNamePrefix  string
	ProfileChainNamePrefix string
)

var (
	// AllHistoricChainNamePrefixes lists all the prefixes that we've used for chains.  Keeping
	// track of the old names lets us clean them up.
	AllHistoricChainNamePrefixes = []string{
		// Current.
		"cali-",

		// Early RCs of Felix 2.1 used "cali" as the prefix for some chains rather than
		// "cali-".  This led to name clashes with the DHCP agent, which uses "calico-" as
		// its prefix.  We need to explicitly list these exceptions.
		"califw-",
		"calitw-",
		"califh-",
		"calith-",
		"calipi-",
		"calipo-",

		// Pre Felix v2.1.
		"felix-",
	}
	// AllHistoricIpfwTableNamePrefixes, similarly contains all the prefixes we've ever used for IP
	// sets.
	AllHistoricIpfwTableNamePrefixes = []string{"felix-", "cali"}
	// LegacyV4IpfwTableNames contains some extra IP set names that were used in older versions of
	// Felix and don't fit our versioned pattern.
	LegacyV4IpfwTableNames = []string{"felix-masq-ipam-pools", "felix-all-ipam-pools"}

	// Rule previxes used by kube-proxy.  Note: we exclude the so-called utility chains KUBE-MARK-MASQ and co because
	// they are jointly owned by kube-proxy and kubelet.
	KubeProxyChainPrefixes = []string{
		"KUBE-FORWARD",
		"KUBE-SERVICES",
		"KUBE-EXTERNAL-SERVICES",
		"KUBE-NODEPORTS",
		"KUBE-SVC-",
		"KUBE-SEP-",
		"KUBE-FW-",
		"KUBE-XLB-",
	}
)

type RuleRenderer interface {
	RPFSkipChain(spoofConfig map[string][]string) *ipfw.Chain
	StaticFilterTableChains(ipVersion uint8) []*ipfw.Chain
	StaticNATTableChains(ipVersion uint8) []*ipfw.Chain
	StaticNATPostroutingChains(ipVersion uint8) []*ipfw.Chain
	StaticRawTableChains(ipVersion uint8) []*ipfw.Chain
	StaticMangleTableChains(ipVersion uint8) []*ipfw.Chain
	StaticFilterForwardAppendRules() []ipfw.Rule

	WorkloadDispatchChains(string, map[proto.WorkloadEndpointID]*proto.WorkloadEndpoint) []*ipfw.Chain
	WorkloadEndpointToIpfwChains(
		table string,
		ifaceName string,
		epTagMapper EndpointTagMapper,
		adminUp bool,
		ingressPolicies []*PolicyGroup,
		egressPolicies []*PolicyGroup,
		profileIDs []string,
	) []*ipfw.Chain
	PolicyGroupToIpfwChains(table string, group *PolicyGroup) []*ipfw.Chain

	WorkloadInterfaceAllowChains(table string, endpoints map[proto.WorkloadEndpointID]*proto.WorkloadEndpoint) []*ipfw.Chain

	EndpointTagDispatchChains(
		table string,
		epTagMapper EndpointTagMapper,
		wlEndpoints map[proto.WorkloadEndpointID]*proto.WorkloadEndpoint,
		hepEndpoints map[string]proto.HostEndpointID,
	) []*ipfw.Chain

	HostDispatchChains(string, map[string]proto.HostEndpointID, string, bool) []*ipfw.Chain
	FromHostDispatchChains(string, map[string]proto.HostEndpointID, string) []*ipfw.Chain
	ToHostDispatchChains(string, map[string]proto.HostEndpointID, string) []*ipfw.Chain
	HostEndpointToFilterChains(
		ifaceName string,
		epTagMapper EndpointTagMapper,
		ingressPolicies []*PolicyGroup,
		egressPolicies []*PolicyGroup,
		ingressForwardPolicies []*PolicyGroup,
		egressForwardPolicies []*PolicyGroup,
		profileIDs []string,
	) []*ipfw.Chain
	HostEndpointToMangleEgressChains(
		ifaceName string,
		egressPolicies []*PolicyGroup,
		profileIDs []string,
	) []*ipfw.Chain
	HostEndpointToRawEgressChain(
		ifaceName string,
		egressPolicies []*PolicyGroup,
	) *ipfw.Chain
	HostEndpointToRawChains(
		ifaceName string,
		ingressPolicies []*PolicyGroup,
		egressPolicies []*PolicyGroup,
	) []*ipfw.Chain
	HostEndpointToMangleIngressChains(
		ifaceName string,
		preDNATPolicies []*PolicyGroup,
	) []*ipfw.Chain

	PolicyToIpfwChains(table string, policyID *proto.PolicyID, policy *proto.Policy, ipVersion uint8) []*ipfw.Chain
	ProfileToIpfwChains(table string, profileID *proto.ProfileID, policy *proto.Profile, ipVersion uint8) (inbound, outbound *ipfw.Chain)
	ProtoRuleToIpfwRules(pRule *proto.Rule, ipVersion uint8) []ipfw.Rule

	MakeNatOutgoingRule(protocol string, action ipfw.Action, ipVersion uint8) ipfw.Rule
	NATOutgoingChain(active bool, ipVersion uint8) *ipfw.Chain

	DNATsToIpfwChains(dnats map[string]string) []*ipfw.Chain
	SNATsToIpfwChains(snats map[string]string) []*ipfw.Chain
	BlockedCIDRsToIpfwChains(cidrs []string, ipVersion uint8) []*ipfw.Chain

	IpfwFilterDenyAction() ipfw.Action
}

type DefaultRuleRenderer struct {
	Config
	inputAllowActions    []ipfw.Action
	filterAllowAction    ipfw.Action
	mangleAllowAction    ipfw.Action
	blockCIDRAction      ipfw.Action
	ipfwFilterDenyAction ipfw.Action
}

func (r *DefaultRuleRenderer) IpfwFilterDenyAction() ipfw.Action {
	return r.ipfwFilterDenyAction
}

func (r *DefaultRuleRenderer) ipfwTableConfig(ipVersion uint8) *ipfwtable.IPVersionConfig {
	if ipVersion == 4 {
		return r.IpfwTableConfigV4
	} else {
		log.WithField("version", ipVersion).Panic("Unknown IP version")
		return nil
	}
}

type Config struct {
	IpfwTableConfigV4 *ipfwtable.IPVersionConfig

	WorkloadIfacePrefixes []string

	IpfwTagAccept   uint16
	IpfwTagPass     uint16
	IpfwTagScratch0 uint16
	IpfwTagScratch1 uint16
	IpfwTagEndpoint uint16
	// ipfwMarkNonCaliEndpoint is an endpoint mark which is reserved
	// to mark non-calico (workload or host) endpoint.
	IpfwTagNonCaliEndpoint uint16
	// IpfwTagFailsafe は、failsafe のチェインで許可したことを示す。
	// 本家の failsafe は ACCEPT でその table の処理だけを終える。IPFW では、呼び出し元の段階が
	// この tag を見て段階を終え、tag を消す（後続の段階へ許可を持ち越さない）。
	IpfwTagFailsafe uint16
	// IpfwTagEstablished は、記録済みの接続（check-state :calico で一致）であることを示す。
	IpfwTagEstablished uint16
	// IpfwTagUntracked は、raw の untracked（doNotTrack）ポリシーで許可したことを示す。
	// 本家の NOTRACK に当たり、filter の段階はこの tag があれば接続の状態を記録しない。
	IpfwTagUntracked uint16

	OpenStackMetadataIP          net.IP
	OpenStackMetadataPort        uint16
	OpenStackSpecialCasesEnabled bool

	VXLANEnabled   bool
	VXLANEnabledV6 bool
	VXLANPort      int
	VXLANVNI       int

	IPIPEnabled            bool
	FelixConfigIPIPEnabled *bool
	// IPIPTunnelAddress is an address chosen from an IPAM pool, used as a source address
	// by the host when sending traffic to a workload over IPIP.
	IPIPTunnelAddress net.IP
	// Same for VXLAN.
	VXLANTunnelAddress   net.IP
	VXLANTunnelAddressV6 net.IP

	AllowVXLANPacketsFromWorkloads bool
	AllowIPIPPacketsFromWorkloads  bool

	WireguardEnabled            bool
	WireguardEnabledV6          bool
	WireguardInterfaceName      string
	WireguardInterfaceNameV6    string
	WireguardipfwTag           uint16
	WireguardListeningPort      int
	WireguardListeningPortV6    int
	WireguardEncryptHostTraffic bool
	RouteSource                 string

	IpfwLogPrefix         string
	EndpointToHostAction      string
	IpfwFilterAllowAction string
	IpfwMangleAllowAction string
	IpfwFilterDenyAction  string

	FailsafeInboundHostPorts  []config.ProtoPort
	FailsafeOutboundHostPorts []config.ProtoPort

	DisableConntrackInvalid bool

	NATPortRange                       numorstring.Port
	IpfwNATOutgoingInterfaceFilter string

	NATOutgoingAddress             net.IP
	BPFEnabled                     bool
	BPFForceTrackPacketsFromIfaces []string
	ServiceLoopPrevention          string
}

var unusedBitsInBPFMode = map[string]bool{
	"ipfwMarkPass":            true,
	"ipfwMarkScratch1":        true,
	"ipfwMarkEndpoint":        true,
	"ipfwMarkNonCaliEndpoint": true,
}

// Rendererを作成
func NewRenderer(config Config) RuleRenderer {
	log.WithField("config", config).Info("Creating rule renderer.")

	// First, what should we do when packets are not accepted.
	var ipfwFilterDenyAction ipfw.Action
	log.Info("packets that are not passed by any policy or profile will be dropped.")
	ipfwFilterDenyAction = ipfw.DenyAction{}

	// Convert configured actions to rule slices.
	// First, what should we do with packets that come from workloads to the host itself.
	// DefaultEndpointToHostAction の設定値は DROP・RETURN・ACCEPT（既定 DROP）。
	// RETURN は本家と同じく default 分岐で扱う。使い方は filterWorkloadToHostChain を参照。
	var inputAllowActions []ipfw.Action
	switch config.EndpointToHostAction {
	case "DROP":
		log.Info("Workload to host packets will be dropped.")
		inputAllowActions = []ipfw.Action{ipfw.DenyAction{}}
	case "ACCEPT":
		log.Info("Workload to host packets will be accepted.")
		inputAllowActions = []ipfw.Action{ipfw.AllowAction{}}
	default:
		log.Info("Workload to host packets will be returned to INPUT chain.")
		inputAllowActions = []ipfw.Action{ipfw.ReturnAction{}}
	}

	// What should we do with packets that are accepted in the forwarding chain
	//
	// iptables の ACCEPT は、その table / hook の処理だけを終え、次の処理段階
	// （raw → mangle → nat → filter、FORWARD の後の POSTROUTING など）へ進む。
	// 一方 IPFW の allow はその通過の評価全体を終える（ipfw(8): "The search terminates."）。
	// allow のままだと、mangle PREROUTING 相当の後の逆変換 NAT や、
	// filter の後の POSTROUTING 相当の SNAT が実行されない。
	//
	// そのため、Calico のチェインの ACCEPT は RETURN で再現し、現在の処理段階だけを終える。
	// 許可の判定結果は Accept の tag で後続の段階に伝える
	// （本家の IptablesFilterAllowAction / IptablesMangleAllowAction = RETURN と同じ仕組み）。
	// 評価の最後は、各区画の skipto 65534 から 65534 / 65535 のルールで終える。
	var filterAllowAction, mangleAllowAction ipfw.Action
	if config.IpfwFilterAllowAction != "RETURN" || config.IpfwMangleAllowAction != "RETURN" {
		log.WithFields(log.Fields{
			"IpfwFilterAllowAction": config.IpfwFilterAllowAction,
			"IpfwMangleAllowAction": config.IpfwMangleAllowAction,
		}).Info("ACCEPT is rendered as RETURN on IPFW so that later stages (NAT, POSTROUTING) still run.")
	}
	log.Info("filter table allowed packets will be returned to the next stage.")
	filterAllowAction = ipfw.ReturnAction{}

	log.Info("mangle table allowed packets will be returned to the next stage.")
	mangleAllowAction = ipfw.ReturnAction{}

	// How should we block CIDRs for loop prevention?
	var blockCIDRAction ipfw.Action
	switch config.ServiceLoopPrevention {
	case "Drop":
		log.Info("Packets to unknown service IPs will be dropped")
		blockCIDRAction = ipfw.DenyAction{}
	default:
		log.Info("Packets to unknown service IPs will be allowed to loop")
	}

	return &DefaultRuleRenderer{
		Config:               config,
		inputAllowActions:    inputAllowActions,
		filterAllowAction:    filterAllowAction,
		mangleAllowAction:    mangleAllowAction,
		blockCIDRAction:      blockCIDRAction,
		ipfwFilterDenyAction: ipfwFilterDenyAction,
	}
}

// TODO: テーブル名付与用関数
func AddTableNameToChainName(table, chainName string) string {
	var prefix string
	switch table {
	case "filter":
		prefix = "F-"
	case "nat":
		prefix = "N-"
	case "mangle":
		prefix = "M-"
	case "raw":
		prefix = "R-"
	default:
		return chainName
	}

	pos := strings.Index(chainName, ChainNamePrefix)
	if pos == -1 {
		return chainName
	}
	insertPos := pos + len(ChainNamePrefix)
	if strings.HasPrefix(chainName[insertPos:], prefix) {
		// すでにテーブル名が付いている（例: cali-F-...）。二重に付けない。
		return chainName
	}
	return chainName[:insertPos] + prefix + chainName[insertPos:]
}
