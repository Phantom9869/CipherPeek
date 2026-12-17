# Hotspot demo: Windows host, Mac client, WSL2 analysis

This is a consensual demo. The teammate joins the owner's hotspot on purpose and browses while the owner watches that traffic. Capturing someone who did not connect through your hotspot, or who did not agree, is illegal. This tool does not sniff Wi-Fi radio. Over-the-air capture of a device that is not a client of this hotspot is not supported.

The owner's Windows laptop is the hotspot, so the Mac's packets cross a Windows virtual adapter. dumpcap (Npcap, the capture driver Wireshark installs) records them there. CipherPeek does not run the capture. It reads the saved `.pcapng` in WSL2 and turns it into the same `ts,direction,length` trace the existing classifier already uses.

The Mac being macOS does not matter to the capture. It is just another client. The only thing you need from it is the IP and MAC the hotspot assigned, so the filter keeps that one device.

## What you need

- Windows 10 or 11 on the laptop that shares the internet. The hotspot is turned on here, not inside WSL.
- Wireshark installed, which brings Npcap and `dumpcap`. If the adapter list is empty, start dumpcap or Wireshark as Administrator.
- The teammate's Mac on the same hotspot, and their agreement to be captured.
- WSL2 Ubuntu with this repo, Python 3.10+, and `tshark` (`sudo apt install tshark`). Reading a file does not need `cap_net_raw`. Live tunnel capture (`scripts/demo.sh`) does: `sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"`.
- WSL2 cannot see the Windows Wi-Fi or hotspot adapter. Do not try to run dumpcap or tcpdump against the hotspot from inside WSL. Capture on Windows, then open the file under `/mnt/c/...`.

## Accuracy, stated plainly

The model shipped in `models/artifacts/model.joblib` was trained on loopback tunnel traces (15 sites, relay on `127.0.0.1`). A hotspot capture is a different distribution: Ethernet frames, a 1500-byte MTU, DNS, and whatever else the Mac sends. A label from that shipped model on a hotspot file is a pipeline check, not an identification.

The model has to be retrained on traces collected through this exact setup (Windows hotspot, this Mac, dumpcap on the hotspot adapter, ingest in WSL2) before a prediction is meaningful. Even then it is a closed world: the guess is one of the sites you trained, and a small collection is marked `unreliable`. Whether that retrained model is accurate on a later visit is not something this repo has measured. Treat any expected accuracy as a hypothesis until you have the cross-validation number from your own traces.

`length` in the trace is the on-wire frame length (tshark `frame.len`, the pcapng original length). `dumpcap -s 96` stores only 96 bytes of each frame and still records the original length. The ingest path uses the original length. Do not train on a mix of these traces and the loopback tunnel traces.

## 1. Turn on the Windows Mobile Hotspot

1. Connect the Windows laptop to the internet (Wi-Fi or Ethernet).
2. Settings → Network & internet → Mobile hotspot.
3. Share your internet connection from the adapter that actually has internet.
4. Edit the network name and password, then turn the hotspot on.
5. Leave it on for the whole capture. Turning it off renames or removes the adapter.

The laptop is now the router for anyone who joins. That is why their packets are visible on the hotspot adapter.

## 2. The Mac connects

On the Mac: join the hotspot SSID and enter the password. Open one site when you are recording, and quit other apps that phone home. Closing other apps is a reasonable way to keep the trace about one page. It is not a measured guarantee that the trace is clean.

The Mac does not run CipherPeek and does not run tcpdump.

## 3. Find the hotspot adapter on Windows

Open an elevated Command Prompt or PowerShell:

```bat
dumpcap -D
```

You want the line whose name looks like `Local Area Connection* 12` (the number varies) and whose description mentions Mobile Hotspot or the Microsoft Wi-Fi Direct virtual adapter. It often appears only while the hotspot is on. Example, not a name you should copy blindly:

```text
5. \Device\NPF_{0123...} (Local Area Connection* 12)
```

PowerShell shows the same adapter:

```powershell
Get-NetAdapter | Where-Object {$_.Name -like "Local Area Connection*"} | Format-Table -AutoSize Name, InterfaceDescription, Status, MacAddress
```

Write down the name in quotes, because it contains a space and a star: `"Local Area Connection* 12"`.

If `dumpcap -D` lists nothing, Npcap is missing or dumpcap is not elevated. Reinstall Wireshark with Npcap, or run the shell as Administrator.

## 4. Find the Mac's IP and MAC

Windows 11 sometimes lists the Mac by name under Settings → Network & internet → Mobile hotspot. That list may not show the IP. The reliable check is ARP, after the Mac has joined and loaded any page:

```bat
arp -a
```

The hotspot gateway is often `192.168.137.1`. The Mac is another address on `192.168.137.0/24`, type `dynamic`. Confirm the number; do not assume `.42`. The physical address on that line is the MAC, printed with dashes (`aa-bb-cc-dd-ee-ff`). CipherPeek also accepts colons.

If two devices are joined, `arp -a` cannot tell you which line is the Mac. Disconnect the other device, or read the IP on the Mac (System Settings → Network → Wi-Fi → Details) and match it.

You only need this pair so the capture and the ingest keep one device. You do not need anything else from macOS.

## 5. Record a pcapng filtered to the Mac

`dumpcap` is the capture tool. tcpdump is not native on Windows; do not depend on it for this demo.

Capture filter (applied while recording), with the Mac's real addresses:

```bat
dumpcap -i "Local Area Connection* 12" -s 96 -w "%USERPROFILE%\Desktop\wiki-000.pcapng" -f "ether host aa-bb-cc-dd-ee-ff or host 192.168.137.42"
```

`-s 96` keeps headers and the original length. `-w` writes pcapng, which is dumpcap's format. `-f` is the capture filter. `ether host` and `host` together keep frames that match the MAC or the IP. Replace the interface, MAC, and IP.

Have the Mac load one site, wait until it finishes, then stop dumpcap with Ctrl+C.

Wireshark does the same job: choose the Mobile Hotspot adapter, set the capture filter to `ether host aa:bb:cc:dd:ee:ff or host 192.168.137.42`, and save as pcapng. A display filter (`eth.addr==aa:bb:cc:dd:ee:ff || ip.addr==192.168.137.42`) only hides packets already recorded. The ingest filter below is the one CipherPeek applies, so a wider capture still works if you pass `--client-ip` and `--client-mac`.

From WSL you can print that dumpcap line without capturing:

```bash
python -m collector.hotspot --suggest-iface "Local Area Connection* 12" \
  --client-ip 192.168.137.42 --client-mac aa:bb:cc:dd:ee:ff
```

Run the printed command on Windows, not in WSL.

## 6. Ingest and predict in WSL2

A Windows path `C:\Users\you\Desktop\wiki-000.pcapng` is `/mnt/c/Users/you/Desktop/wiki-000.pcapng` in WSL2. The CLI says so if you pass the `C:\` form by mistake. `/mnt/c` is fine for a file this size. If reads are slow, copy the pcapng into the Linux home directory first.

```bash
cd ~/CipherPeek
source .venv/bin/activate
python -m collector.hotspot \
  --pcap /mnt/c/Users/you/Desktop/wiki-000.pcapng \
  --client-ip 192.168.137.42 \
  --client-mac aa:bb:cc:dd:ee:ff \
  --out var/hotspot_trace.csv
```

Both selectors are optional, but pass both when you have them. With both set, a frame is kept only when the same end of the frame matches the IP and the MAC. That drops another device that happens to share a lookalike address. Direction is `+1` when the frame comes from the Mac and `-1` when it is going to the Mac.

The command writes `var/hotspot_trace.csv` (`ts,direction,length`) and prints JSON:

- `prediction` is the on-disk model. Until you retrain, read `model_note` and do not quote the label.
- `defense` is modes 0, 1, and 2. Mode 0 is the trace as captured. Modes 1 and 2 are an offline simulation of the tunnel defenses on those lengths, scored by the same model (zero-shot). This does not morph the Mac's live traffic. The defense only shapes bytes that go through the CipherPeek proxy. `defense_note` says the same thing. A retrained attacker is a different number; on the loopback set, mode 2 zero-shot falls and retraining brings accuracy back (RESULTS.md).

A sample file in the repo is the same shape, synthetic, and not a recording of a Mac:

```bash
python -m collector.hotspot \
  --pcap data/samples/hotspot_one_client.pcapng \
  --client-ip 192.168.137.42 \
  --client-mac 02:11:22:33:44:55 \
  --out var/hotspot_sample.csv
```

That file is a nanosecond pcapng whose interface name is `Local Area Connection* 12`, with one other device mixed in and one frame stored at snaplen 96 whose on-wire length is 1500. The kept trace has four packets. The printed site is whatever the loopback model says. It is a chain check.

To play that trace on the dashboard Top 5 race, start `bash scripts/demo.sh` (or the page on port 8080) and add `--replay`. Packets are fed over a few seconds. A capture shorter than six seconds is stretched so the bars are visible; longer captures follow their own timing, with any gap above 0.4 seconds shortened. The race is still only the trained classes.

```bash
python -m collector.hotspot \
  --pcap data/samples/hotspot_one_client.pcapng \
  --client-ip 192.168.137.42 \
  --client-mac 02:11:22:33:44:55 \
  --out var/hotspot_sample.csv \
  --replay
```

The same flag works on a real Windows capture path (`/mnt/c/...`). If the bars do not move, rerun without `--replay` and read the printed JSON. The trace file is written either way.

`make hotspot PCAP=data/samples/hotspot_one_client.pcapng IP=192.168.137.42 MAC=02:11:22:33:44:55` is the same command.

## 7. Calibrate on this setup, then retrain

Do this only after the Friday tunnel demo if you still want the loopback model in `models/artifacts/`. Training into that directory replaces it. Collect into a separate tree and train into a separate directory.

For each site you care about, repeat a handful of visits. The trainer marks a run `unreliable` below 30 traces or below 5 per site. Five visits per site is enough to see the pipeline; it is not a number to quote. Thirty matches the loopback collection. Use the same sites you will ask the model to name. A site that is not in the training set cannot be predicted as itself.

Per visit: Mac loads only that site, Windows dumpcap writes a new pcapng, WSL ingests it with `--no-predict` so a wrong label is not sitting in the CSV.

```bash
python -m collector.hotspot \
  --pcap /mnt/c/Users/you/Desktop/wiki-000.pcapng \
  --client-ip 192.168.137.42 \
  --client-mac aa:bb:cc:dd:ee:ff \
  --out data/traces/hotspot/en.wikipedia.org/000.csv \
  --no-predict
```

The label is the directory name, same as the tunnel collector. Then:

```bash
python -m models.train \
  --traces data/traces/hotspot \
  --out models/artifacts/hotspot \
  --results results/hotspot.json
```

`--results results/hotspot.json` keeps `results/latest.json` (the loopback table the dashboard shows) unchanged. If `unreliable` is true, say the set is too small.

Score a new capture with that model:

```bash
python -m collector.hotspot \
  --pcap /mnt/c/Users/you/Desktop/wiki-live.pcapng \
  --client-ip 192.168.137.42 \
  --client-mac aa:bb:cc:dd:ee:ff \
  --model models/artifacts/hotspot/model.joblib \
  --out var/hotspot_trace.csv
```

There is no live hotspot strip on the dashboard. The dashboard scores the CipherPeek tunnel (`var/live_packets.csv`). Hotspot prediction is this command, on a file you just saved.

## 8. Morphing before and after

Two different comparisons. Do not merge them when you speak.

**On stage, in WSL, the tunnel.** `scripts/demo.sh`, then a trained site in mode 0, then mode 2 and the same site again. The live guess is the mode-0 model. Mode 2 is zero-shot. The table's Retrained column is the attacker who trains on the defense. PRESENTING.md is the order. That demo does not use the Mac or the hotspot.

**On a hotspot trace, offline.** The JSON `defense` array is the same model on the raw lengths and on simulated padded and morphed lengths. It shows what those defenses would do to this length sequence. It is not the Mac's browser being morphed, and it is not a retrained attacker. To actually morph traffic you have to send it through the CipherPeek proxy. A Mac browsing normally through the hotspot does not do that.

## Permissions

| Action | Where | Privilege |
| --- | --- | --- |
| dumpcap / Wireshark on the hotspot adapter | Windows | Administrator if Npcap does not list the adapter |
| Read the pcapng and run the classifier | WSL2 | none |
| `scripts/demo.sh` tshark on `lo` | WSL2 | `cap_net_raw,cap_net_admin` on dumpcap, or root |

## What this is not

- Not over-the-air. A laptop that is merely nearby, and not joined to this hotspot, is invisible to this capture.
- Not a claim that the shipped model names the Mac's site.
- Not a claim that morphing defeats an attacker who retrains. The loopback measurement says the opposite.
- Not tcpdump. The Windows capture tool is dumpcap/Npcap. tcpdump matters only if you later capture on a Linux AP interface, which is not this demo.
