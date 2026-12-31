// Command gngsw-virtual serves simulated NETGEAR switches on local ports, for
// trying out gngsw and other tools without a switch.
//
// Usage:
//
//	gngsw-virtual -model KEY [-model KEY ...] [flags]
//	gngsw-virtual -all [flags]
//
// # Flags
//
//	-model KEY            model to serve; may be repeated
//	-all                  serve every registered model, and ignore -model
//	-host ADDRESS         address to listen on (default 127.0.0.1)
//	-community TEXT       SNMP community, for reads and writes (default public)
//	-http-password TEXT   password for the web UI, SSH and telnet (default password)
//	-console              also a serial console on models with a command line
//	-port N               UDP port for SNMP or NSDP (default 0: any free port)
//	-http-port N          TCP port for the web UI (default 0: any free port)
//
// -port and -http-port can be used with a single model only. The SSH and telnet
// login is admin. The password for NSDP writes is always "password".
//
// # Output
//
// Standard output gets one line of JSON for each switch that started, and
// nothing else. Ports the model does not have are left out:
//
//	{"model":"gsm7252ps","host":"127.0.0.1","snmp_port":16161,"http_port":18080,"https_port":40001,"ssh_port":40002,"telnet_port":40003,"community":"public","password":"password"}
//
// With -console there are also "console", the path of a pseudo-terminal, on Linux only, and
// "console_port", a TCP port that passes on every byte, as a console server does. Each is a
// console of its own, where a session stays open until somebody logs out:
//
//	gngsw --model gsm7252ps --http-password password --backend console --console /dev/pts/7 ports
//	gngsw --model gsm7252ps --http-password password --backend console --console tcp://127.0.0.1:40004 ports
//
// Messages go to standard error. In another terminal, use the ports like this:
//
//	gngsw --host 127.0.0.1:16161 --model gsm7252ps --community public ports
//
// It runs until it is interrupted or its standard input ends. To run it in the
// background, keep the input open, for example with "tail -f /dev/null |
// gngsw-virtual -model gsm7252ps".
//
// The exit code is 0 after a normal stop, 1 if no switch could be started, and
// 2 for wrong usage.
//
// The simulation is described in the documentation of package virtual.
package main
