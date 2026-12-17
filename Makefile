# Run every target from the repository root.
PYTHON ?= python3
LISTEN ?= 127.0.0.1:9050
RELAY ?= 127.0.0.1:9051
CONTROL ?= 127.0.0.1:9052

.PHONY: help certs relay client collect lab train infer dashboard test fetch demo visit hotspot

help:
	@echo "demo      relay + client + tshark + dashboard (Ctrl+C stops them)"
	@echo "visit     scripts/visit.sh SITE=example.com   (demo must be up)"
	@echo "certs     write certs/relay.crt (also happens automatically)"
	@echo "relay     TLS exit on $(RELAY)"
	@echo "client    browser proxy on $(LISTEN), control on $(CONTROL)"
	@echo "fetch     curl example.com through the proxy (relay and client must be up)"
	@echo "collect   15 sites x 30 visits, resume on. Override with VISITS= or LIMIT="
	@echo "lab       recollect on a real NIC: make lab IFACE=eth0"
	@echo "train     fit the random forest on data/traces/mode0"
	@echo "dashboard live page on http://127.0.0.1:8080"
	@echo "test      pytest"
	@echo "hotspot   pcap -> trace -> guess: make hotspot PCAP=... IP=... MAC=..."

certs:
	$(PYTHON) scripts/gen_certs.py

relay: certs
	$(PYTHON) -m proxy.relay --listen $(RELAY) --mode 0

client: certs
	$(PYTHON) -m proxy.client --listen $(LISTEN) --relay $(RELAY) --control $(CONTROL) --mode 0

fetch:
	curl -fsS -o /dev/null -w "http %{http_code}\n" -x http://$(LISTEN) http://example.com/
	curl -fsS -o /dev/null -w "https %{http_code}\n" -x http://$(LISTEN) https://example.com/

collect:
	$(PYTHON) -m collector.capture --visits $(or $(VISITS),30) $(if $(LIMIT),--limit $(LIMIT),)

lab:
	@test -n "$(IFACE)" || { echo "set IFACE to the lab NIC, e.g. make lab IFACE=eth0"; exit 1; }
	$(PYTHON) -m collector.capture --lab --iface $(IFACE) --visits $(or $(VISITS),30)

demo:
	bash scripts/demo.sh

visit:
	bash scripts/visit.sh $(or $(SITE),example.com)

train:
	$(PYTHON) -m models.train --traces data/traces/mode0 --out models/artifacts --results results/latest.json

infer:
	$(PYTHON) -m models.infer_live --model models/artifacts/model.joblib --trace $(TRACE)

dashboard:
	$(PYTHON) -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080

test:
	$(PYTHON) -m pytest -q

hotspot:
	@test -n "$(PCAP)" || { echo "set PCAP=path and IP= and/or MAC="; exit 1; }
	@test -n "$(IP)$(MAC)" || { echo "set IP= and/or MAC="; exit 1; }
	$(PYTHON) -m collector.hotspot --pcap "$(PCAP)" $(if $(IP),--client-ip "$(IP)",) $(if $(MAC),--client-mac "$(MAC)",) --out "$(or $(OUT),var/hotspot_trace.csv)"
