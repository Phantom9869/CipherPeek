# Run every target from the repository root.
PYTHON ?= python3
LISTEN ?= 127.0.0.1:9050
RELAY ?= 127.0.0.1:9051
CONTROL ?= 127.0.0.1:9052

.PHONY: help certs relay client collect train infer dashboard test fetch

help:
	@echo "certs     write certs/relay.crt (also happens automatically)"
	@echo "relay     TLS exit on $(RELAY)"
	@echo "client    browser proxy on $(LISTEN), control on $(CONTROL)"
	@echo "fetch     curl example.com through the proxy (relay and client must be up)"
	@echo "collect   Playwright + tshark. Override with VISITS=3 LIMIT=3"
	@echo "train     fit the random forest on data/traces/mode0"
	@echo "dashboard live page on http://127.0.0.1:8080"
	@echo "test      pytest"

certs:
	$(PYTHON) scripts/gen_certs.py

relay: certs
	$(PYTHON) -m proxy.relay --listen $(RELAY) --mode 0

client: certs
	$(PYTHON) -m proxy.client --listen $(LISTEN) --relay $(RELAY) --control $(CONTROL) --mode 0

fetch:
	curl -fsS -o /dev/null -w "http %{http_code}\n" -x http://127.0.0.1:9050 http://example.com/
	curl -fsS -o /dev/null -w "https %{http_code}\n" -x http://127.0.0.1:9050 https://example.com/

collect:
	$(PYTHON) -m collector.capture --visits $(or $(VISITS),3) --limit $(or $(LIMIT),0) --tunnel-port 9051 --proxy-port 9050 --control-port 9052

train:
	$(PYTHON) -m models.train --traces data/traces/mode0 --out models/artifacts --results results/latest.json

infer:
	$(PYTHON) -m models.infer_live --model models/artifacts/model.joblib --trace $(TRACE)

dashboard:
	$(PYTHON) -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080

test:
	$(PYTHON) -m pytest -q
