package virtual

import (
	"reflect"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// What a restart does to a field.
const (
	saved = "saved" // back to what it was when the configuration was saved
	kept  = "kept"  // left alone
	reset = "reset" // its zero value, or a pointer to 0
	parts = "parts" // a struct of which each field is listed below
	apart = "apart" // not changed here: working data, or it says what a restart does
)

// fieldsAtARestart names every field of a State. A field that is added later has to be
// decided on, in runningConfig and copyConfig too if it is saved.
var fieldsAtARestart = map[reflect.Type]map[string][]string{
	reflect.TypeFor[State](): {
		saved: {"Pvids", "Hostname", "Dot1qVLANsOff", "SwitchportMode", "SwitchportAccessVlan", "SwitchportNativeVlan",
			"SwitchportAllowedVlans", "SwitchportGeneralUntagged", "SwitchportGeneralTagged"},
		parts: {"Ports", "Vlans", "Poe", "PoeConfig", "Mgmt", "MgmtIPv6", "Users", "Services", "Syslog", "SNMPCommunities", "SNMPv3Users", "SaveConfig", "Restart"},
		reset: {"EventLog"},
		kept: {
			// Measured, or of the device itself.
			"PoeBudget", "Sensors", "HTTPSensors", "EntityComponents", "Macs", "BridgePorts", "Lldp", "LAGs", "ModelName", "Serial", "Firmware",
			"NsdpMac", "SysDescr", "SysObjectID", "UploadedCert", "ScpCertDeploy",
			// Settings that nothing here writes.
			"NsdpPassword", "NsdpQosEngine", "NsdpPortMirroringDest", "NsdpPortMirroringSources", "NsdpIgmpSnoopingEnabled",
			"NsdpIgmpSnoopingVlan", "NsdpBroadcastFiltering", "NsdpLoopDetection",
			// How the fake behaves.
			"HideCommunityNames", "ShownCommunities", "HideLAGMembers", "PortTableDelay", "NoPortTable", "NoPoETable", "OldPoETable", "NsdpAuthV2",
			"HTTPMaxSessions", "Dot1dBaseMacASCII", "VLANPortListWidth", "ScpFiles", "VlanMembershipPage", "Reload", "Shell",
		},
		apart: {"Fault", "received", "ModelKey", "webCertificate", "sshHostKey", // saved, see TestARestartAndACopiedHostKey
			"PDUEgressWrites", "Reboots", "mu", "servedOff", "boot", "generation"},
	},
	reflect.TypeFor[PortSim](): {
		saved: {"Admin", "Description", "FlowControl", "PhysicalMode", "KeptType", "AutonegAdmin", "SpeedAdmin", "DuplexAdminMode"},
		kept:  {"Name", "Link", "Speed", "IfType", "ServesEtherlike", "InLAG"},
		reset: {"RxOctets", "TxOctets", "RxUcast", "TxUcast", "RxErrors", "TxErrors", "RxMcast", "RxBcast", "TxMcast", "TxBcast", "RxDiscards", "TxDiscards",
			"RxFCSErrors", "RxAlignmentErrors", "RxTooShort", "RxFragments", "RxJabbers", "SingleCollisions", "MultipleCollisions", "LinkDownEvents"},
	},
	reflect.TypeFor[PoeSim]():         {saved: {"Admin"}, kept: {"Detect", "PowerMw"}, reset: {"CliStatusLagReads"}},
	reflect.TypeFor[PoeConfigSim]():   {saved: {"Priority", "PowerMode", "LimitType", "LimitMw", "DetectionType"}, kept: {"HighPower", "MaxPowerMw", "Class"}},
	reflect.TypeFor[VlanSim]():        {saved: {"Name", "Member", "Untagged", "ConfiguredOnly"}, apart: {"NoStaticRow"}}, // nothing writes it
	reflect.TypeFor[MgmtSim]():        {saved: {"Address", "Netmask", "Gateway", "Mode"}},
	reflect.TypeFor[MgmtIPv6Sim]():    {saved: {"Enabled", "Interface", "Gateway", "Gateways", "DHCP", "Autoconfig"}, parts: {"Addresses"}},
	reflect.TypeFor[IPv6AddressSim](): {saved: {"Address", "PrefixLen", "Origin", "Configured"}},
	reflect.TypeFor[UserSim]():        {saved: {"Name", "HTTPAccessMode", "CLIAccessMode", "SNMPv3Access", "SNMPv3Auth", "SNMPv3Encryption"}},
	reflect.TypeFor[ServiceSim](): {saved: {"Enabled", "Port", "CLIPort", "NewSessions", "MaxSessions", "Present"}, // the host keys too, but see TestARestartAndTheCertificate
		reset: {"Generating"}, kept: {"GeneratingShows"}},
	reflect.TypeFor[SyslogSim]():          {saved: {"AdminMode", "LocalPort"}, parts: {"Collectors"}},
	reflect.TypeFor[SyslogCollectorSim](): {saved: {"Host", "Port", "Severity", "Status", "Index"}},
	reflect.TypeFor[SNMPCommunitySim]():   {saved: {"Index", "Name", "Address", "Mask", "Access", "Status"}},
	reflect.TypeFor[SNMPv3UserSim]():      {saved: {"Name", "AuthProtocol", "PrivProtocol"}},
	reflect.TypeFor[RestartSim]():         {kept: {"Down"}, apart: {"Restarts"}},
	reflect.TypeFor[SaveConfigSim](): {
		kept:  {"SaveValue", "Status", "StatusOnSave", "Refuse", "Answer", "Question", "Log", "Logs", "InProcessDelay", "InProcess", "Requests"},
		apart: {"Clock", "SavesAtOnce", "saved", "logged", "RequestedAt", "pending"}, // see TestARestartEndsASaveForGood
	},
}

// partOf returns a pointer to one struct of type typ in st, and a function that stores it,
// or nil if st has none.
func partOf(st *State, typ reflect.Type) (part any, store func()) {
	store = func() {}
	switch typ {
	case reflect.TypeFor[State]():
		return st, store
	case reflect.TypeFor[MgmtSim]():
		return &st.Mgmt, store
	case reflect.TypeFor[MgmtIPv6Sim]():
		return &st.MgmtIPv6, store
	case reflect.TypeFor[IPv6AddressSim]():
		if len(st.MgmtIPv6.Addresses) == 0 {
			return nil, nil
		}
		return &st.MgmtIPv6.Addresses[0], store
	case reflect.TypeFor[SyslogSim]():
		return &st.Syslog, store
	case reflect.TypeFor[RestartSim]():
		return &st.Restart, store
	case reflect.TypeFor[SaveConfigSim]():
		return &st.SaveConfig, store
	case reflect.TypeFor[PoeConfigSim]():
		if c, ok := st.PoeConfig[1]; ok {
			return &c, func() { st.PoeConfig[1] = c }
		}
	case reflect.TypeFor[ServiceSim]():
		if s, ok := st.Services["http"]; ok {
			return &s, func() { st.Services["http"] = s }
		}
	case reflect.TypeFor[PortSim]():
		if p := st.Ports[1]; p != nil {
			return p, store
		}
	case reflect.TypeFor[PoeSim]():
		if p := st.Poe[1]; p != nil {
			return p, store
		}
	case reflect.TypeFor[VlanSim]():
		if v := st.Vlans[1]; v != nil {
			return v, store
		}
	case reflect.TypeFor[UserSim]():
		if len(st.Users) > 0 {
			return &st.Users[0], store
		}
	case reflect.TypeFor[SyslogCollectorSim]():
		if len(st.Syslog.Collectors) > 0 {
			return &st.Syslog.Collectors[0], store
		}
	case reflect.TypeFor[SNMPCommunitySim]():
		if len(st.SNMPCommunities) > 0 {
			return &st.SNMPCommunities[0], store
		}
	case reflect.TypeFor[SNMPv3UserSim]():
		if len(st.SNMPv3Users) > 0 {
			return &st.SNMPv3Users[0], store
		}
	}
	return nil, nil
}

// change makes v another value, in place where it can, as a write does.
func change(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Uint8, reflect.Uint64:
		v.SetUint(v.Uint() + 1)
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Struct, reflect.Array:
		if v.Kind() == reflect.Array {
			change(t, v.Index(0))
		} else {
			change(t, v.Field(0))
		}
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		change(t, v.Elem())
	case reflect.Slice:
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		change(t, v.Index(0))
	case reflect.Map:
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
		key := reflect.New(v.Type().Key()).Elem()
		change(t, key) // 1 or "x"
		value := reflect.New(v.Type().Elem()).Elem()
		if old := v.MapIndex(key); old.IsValid() {
			value.Set(old)
		}
		change(t, value)
		v.SetMapIndex(key, value)
	default:
		t.Fatalf("how to change a %s?", v.Type())
	}
}

func isEmpty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Map, reflect.Slice:
		return v.Len() == 0
	case reflect.Pointer:
		return !v.IsNil() && v.Elem().IsZero()
	default:
		return v.IsZero()
	}
}

// Every field, one at a time, is after a restart what fieldsAtARestart says, twice in a
// row, and State.Unsaved notices a change to every saved one.
func TestWhatARestartDoesToEveryField(t *testing.T) {
	tried := map[string]bool{}
	for typ, fates := range fieldsAtARestart {
		fate := map[string]string{}
		for f, names := range fates {
			for _, name := range names {
				if _, exists := typ.FieldByName(name); !exists || fate[name] != "" {
					t.Errorf("%s.%s: no such field, or listed twice", typ.Name(), name)
				}
				fate[name] = f
			}
		}
		for i := range typ.NumField() {
			name := typ.Field(i).Name
			switch what := typ.Name() + "." + name; fate[name] {
			case "":
				t.Errorf("%s: say in fieldsAtARestart what a restart does to it", what)
			case parts, apart:
			default:
				for _, m := range model.Models() {
					if checkField(t, m.Key, typ, i, fate[name]) {
						tried[what] = true
					}
				}
				if !tried[what] {
					t.Errorf("%s: no model has one", what)
				}
			}
		}
	}
}

func checkField(t *testing.T, key string, typ reflect.Type, i int, fate string) bool {
	t.Helper()
	sw, err := NewVirtualSwitch(key, WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	if len(st.Ports) == 0 {
		return false // nothing is known of this model
	}
	st.SaveConfig.SavesAtOnce = false
	if len(st.Syslog.Collectors) == 0 {
		st.Syslog.Collectors = []SyslogCollectorSim{{Host: "192.0.2.1", Port: 514, Index: 1}}
	}
	if len(st.SNMPv3Users) == 0 {
		st.SNMPv3Users = []SNMPv3UserSim{{Name: "x"}}
	}
	if v := st.Vlans[1]; v != nil {
		v.Member[1] = true // or the untagged bit of port 1 means nothing
	}
	st.saveNow()
	what := key + ": " + typ.Name() + "." + typ.Field(i).Name
	for range 2 {
		part, store := partOf(st, typ)
		if part == nil {
			return false
		}
		before, _ := partOf(st.Snapshot(), typ)
		change(t, reflect.ValueOf(part).Elem().Field(i))
		store()
		changed, _ := partOf(st.Snapshot(), typ)
		if fate == saved && !st.Unsaved() {
			t.Errorf("%s: Unsaved does not notice a change", what)
		}
		st.reboot()()
		after, _ := partOf(st, typ)
		field := func(of any) reflect.Value { return reflect.ValueOf(of).Elem().Field(i) }
		got, want := field(after), field(before)
		if fate == kept {
			want = field(changed)
		}
		if same := reflect.DeepEqual(got.Interface(), want.Interface()); fate == reset && !isEmpty(got) || fate != reset && !same {
			t.Errorf("%s: %v after a restart; it was %v, then %v, and should be %s", what, got, field(before), field(changed), fate)
		}
		if reflect.DeepEqual(field(before).Interface(), field(changed).Interface()) {
			t.Errorf("%s: the test did not change it", what)
		}
	}
	return true
}
