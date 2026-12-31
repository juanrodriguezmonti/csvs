#!/usr/bin/env bash
# The workflow of paper Section 10.3 against local services. Needs csvs-seal on PATH.
set -e
D=$(mktemp -d); cd $D; trap 'kill $(jobs -p) 2>/dev/null' EXIT
for i in 1 2 3 4; do csvs-seal keygen --role witness -o w$i.key >/dev/null; csvs-seal witness-serve --key w$i.key --origin record.example/csvs --state w$i.state --port 840$i >/dev/null & done
csvs-seal record-config --origin record.example/csvs --quorum 3 --witness w1.key.pub --witness w2.key.pub --witness w3.key.pub --witness w4.key.pub -o record.cfg
sleep 1
csvs-seal record-serve --record-config record.cfg --state record.state --port 8300 --interval 2 --witness http://127.0.0.1:8401 --witness http://127.0.0.1:8402 --witness http://127.0.0.1:8403 --witness http://127.0.0.1:8404 >/dev/null &
R="--record http://127.0.0.1:8300 --record-config record.cfg"
csvs-seal authority-keygen --record-config record.cfg --min-embargo 30 --service 7 --filing 1 -o acme.key
csvs-seal manifest --key acme.key --program acme -o acme.manifest --pin acme.pin
csvs-seal keygen --role infrastructure -o platform.key
csvs-seal serve --key platform.key --program acme --manifest acme.manifest --context acme.example/bugbounty --state platform-state --port 8080 --poll 1 $R >/dev/null &
sleep 2
csvs-seal keygen -o me.key
csvs-seal seal --key me.key --manifest acme.manifest --pin acme.pin --context acme.example/bugbounty --publish-on 2027-04-01 --field title="IDOR in /api/invoices" --field asset=api.acme.example --field weakness=CWE-639 --field details="..." -o report.csvs --bundle report.bundle
csvs-seal submit --artifact report.csvs --key me.key --program acme --platform-pub platform.key.pub --url http://127.0.0.1:8080 --timestamp --local-tsa tsa $R -o report.receipt
csvs-seal verify --artifact report.csvs --receipt report.receipt --platform-pub platform.key.pub --pin acme.pin --manifest acme.manifest --sub-pub me.key.pub --timestamp report.csvs.tsr --tsa-root tsa/root.pem
csvs-seal watch --key acme.key --url http://127.0.0.1:8080 --platform-pub platform.key.pub --context acme.example/bugbounty --out inbox $R
F=$(ls inbox/*.csvs); csvs-seal open --key acme.key --artifact $F --sub-pub ${F%.csvs}.pub -o report.open
J="csvs-seal judge --artifact report.csvs --url http://127.0.0.1:8080 --manifest acme.manifest --pin acme.pin --platform-pub platform.key.pub --context acme.example/bugbounty $R"
$J
csvs-seal extend-sign --key me.key --artifact report.csvs --until 2027-06-01 -o a.sig; csvs-seal extend-sign --key acme.key --artifact report.csvs --until 2027-06-01 -o b.sig
csvs-seal extend --artifact report.csvs --until 2027-06-01 --sub-sig a.sig --auth-sig b.sig $R
$J
csvs-seal publish --statement report.open $R; $J
echo "--- platform down: direct filing"
csvs-seal seal --key me.key --manifest acme.manifest --pin acme.pin --context acme.example/bugbounty --publish-on 90 --field report=two -o r2.csvs --bundle r2.bundle
csvs-seal submit --artifact r2.csvs --key me.key --program acme --platform-pub platform.key.pub --url http://127.0.0.1:9 $R
csvs-seal watch --key acme.key --url http://127.0.0.1:8080 --platform-pub platform.key.pub --context acme.example/bugbounty --out inbox $R
csvs-seal duplicate --key acme.key --artifact r2.csvs --prior report.csvs -o dup $R || echo "(refused while a report is sealed, as intended)"
csvs-seal dispute --key me.key --artifact r2.csvs $R
csvs-seal refute --key me.key --bundle r2.bundle -o arb.coins; csvs-seal refute --key me.key --bundle r2.bundle $R || echo "(refused without --disclose, as intended)"
csvs-seal inspect r2.csvs | head -4; csvs-seal inspect record.cfg | head -2
