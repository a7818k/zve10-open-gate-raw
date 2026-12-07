# Observing the firmware callers of DFE stores

The passive QEMU plugin records the original instruction, virtual device address, store value, SP and LR for selected ILCE-6400 v2.00 writes. It can corroborate an enclosing call by observing its instruction, destination and stack frame. All observations and rule files are local. A fresh capture needs the matching Sony updater, repository QEMU with plugin API v7, the project Python environment, and GLib. [Stock WBI setup and 60p procedure](evidence/8149-dfeout-stock-mode-trace-recipe.md)

## Choose the monitored stores

Supply a JSON list of `[writer_pc, device_address, value]` triples. Integers and quoted hexadecimal literals are accepted. A JSON object mapping PCs to lists of `[address, value]` pairs is also accepted. Use even instruction addresses for the writers. For example, an earlier stock run observed `[ "0x6378b5f6", "0xfc088f04", 1 ]`. A qualifying store must match all three fields.

For the 60p caller census, start with the joint unfiltered `WSTORE` trace and MOVIE marker from the stock procedure. This command derives the input for the exact 11.500-second window from that run. Use fresh output filenames.

```sh
export JOINT="$RUNROOT/joint-movie60"
python - <<'PY'
import json, os, re
from pathlib import Path
from tools.research.dfeout_domains import domain_for_address

root = Path(os.environ["RUNROOT"])
run = Path(os.environ["JOINT"])
events = [json.loads(line) for line in (run / "events.jsonl").read_text().splitlines()]
start, = (e["monotonic"] for e in events if e["event"] == "movie")
pattern = re.compile(r"t=([\d.]+) cpu=\d+ STORE pc=([a-f0-9]+) addr=([a-f0-9]+) val=([a-f0-9]+)")
writers = set()
with (run / "trace.txt").open() as trace:
    for line in trace:
        match = pattern.search(line)
        if match and 0 <= float(match[1]) - start <= 11.5:
            pc, addr, value = (int(field, 16) for field in match.groups()[1:])
            if domain_for_address(addr):
                writers.add((pc, addr, value))
with (root / "writers.json").open("x") as output:
    json.dump(sorted(writers), output)
PY
```

## Build and attach the observer

Run from the repository root. Set `RUNROOT` and `A6400_QEMU_DIR` as in the stock procedure. On macOS, add `-undefined dynamic_lookup` to the compiler invocation. The rule builder verifies the SHA-256 of the entire ORIL, `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. It accepts up to 4,096 writer triples, 4,096 candidate returns and 65,536 distinct sample contexts. It writes its output exclusively to a new file.

```sh
cc -O2 -Wall -fPIC -shared -I"$A6400_QEMU_DIR/include/plugins" \
  $(pkg-config --cflags glib-2.0) emulators/qemu-a6400/tools/dfeout_call_context.c \
  -o "$RUNROOT/call-context.so" $(pkg-config --libs glib-2.0)
python -m tools.research.dfeout_call_context --firmware "$RUNROOT/data/av-cam.bin" \
  --writers "$RUNROOT/writers.json" --max-samples 16384 --output "$RUNROOT/discover.rules"
```

For each pass use a fresh stock session, fresh card and output directory. In the E8149 stock procedure's Python observation block select `MODE=movie60`. Set `CALL_RULES` to the absolute path of the rules file and `CALL_PASS` to a new label such as `discover` or `confirm`. Replace its `out = ...` line and `plugin = ...` line respectively with the following lines. Keep the existing QMP arguments, peripheral settings, menu procedure and timestamps.

```python
out = base / os.environ["CALL_PASS"]
# Inside observe(**kwargs):
plugin = (f'{base}/call-context.so,rules={os.environ["CALL_RULES"]},log={out}/trace.txt,'
          f'start={out}/start')
if os.environ["CALL_PASS"] == "confirm":
    entries = (0x639244d4, 0x63922d40, 0x63923874, 0x63be3c88, 0x63d3ce7c,
               0x639258c4, 0x63926104, 0x6375b08c, 0x6377dc08)
    plugin += ',external=0x5f4e3320' + ''.join(f',entry={pc:#x}' for pc in entries)
```

The optional `external=0x5f4e3320` is the identified LIRO interrupt-wrapper continuation for this WBI. Its original kernel module relocation and A32 BLX r5 encoding are checked separately in the [native LIRO test](../tests/test_dfeout_full_system_routing.py). Omit this argument for a run without a verified external relocation.

Add the following two lines at the start of the existing `record(event)` function. Use paths without commas or spaces. Keep the host marker absent at launch. Calls are observed from boot. Only matching stores after the host marker are sampled.

```python
    if event == "movie":
        (out / "start").touch(exist_ok=False)
```

Use the completed discovery pass to create the second rules file. Repeat the same stock procedure using the new file and a new `CALL_PASS`. If candidate LRs are already available, supply `--returns <file.json>` in place of `--discover-from`. The JSON list contains actual link values, including the low Thumb-state bit. The ARM/Thumb mode and immediate or register target are decoded from the pinned image. A return must have a unique preceding BL or BLX of the correct length. The preparer rejects invalid user-supplied candidates. Discovery retains only decodable ones.

```sh
python -m tools.research.dfeout_call_context --firmware "$RUNROOT/data/av-cam.bin" \
  --writers "$RUNROOT/writers.json" --discover-from "$RUNROOT/discover/trace.txt" \
  --max-samples 16384 --output "$RUNROOT/confirm.rules"
```

The pass ends with E8149's bounded observation and normal emulator shutdown. For the census, retain only samples whose host monotonic timestamps fall between the MOVIE event and +11.500 seconds. The record includes width and at most one sample per writer, address, value, live LR, 4 KiB SP page and width for the whole marked interval. Schedule and transferred P2S values can vary between runs. Preserve both event logs, screenshots and rule/trace hashes. Final `end ... limited=0` documents observation through normal shutdown. Missing completion, a cap, zero readable stack bytes or incomplete store coverage limits conclusions.

## Reading a witness

- `R<offset>:<word>` is an ORIL-looking word seen during discovery. Values on the stack and the raw current LR can outlive a call.
- On a byte-matched original call, the observer records the caller SP, actual return value and immediate or register-resolved destination. The next observed ORIL translation block on the same core must begin at that destination. For a supplied `entry` PC the observer requires a stronger match. The guest must reach that exact instruction with the call’s recorded LR, caller SP and resolved target address. This also covers a delayed or migrated branch. Up to 64 candidate entry PCs can be supplied. A subsequent visit to the continuation with that same SP retires the activation. Calls and normal returns share a table across the four CPUs so that an ordinary migration can be observed. An interrupt or unrelated block between the call and its observed target can suppress evidence.
- `A<offset>:<return>:<target>` means the saved guest word at `store_SP + offset` equals an active call's return and the caller SP equals `store_SP + offset + 4`. `L<offset>:<return>:<target>` means the current LR matches a live call and its caller SP equals `store_SP + offset`. An L record can arise with offset zero, including in a leaf without a saved stack word. Immediate target addresses use the decoder's representation. A register-resolved target preserves its original ISA bit.
- Stack reads stay within the observed 8 KiB guest stack boundary, up to 6,144 bytes, at aligned SPs in the configured guest RAM VA interval. The test only qualifies normal returns and the specified saved-word convention. Tail calls, exception unwinding and interrupted guest-task ancestry require independent attribution. With the optional external continuation, `X<offset>:<word>` records its literal presence on the stack. For A/L credit the byte-checked A32 BLX r5, its actual ORIL handler destination and its normal continuation are instrumented. An external return appearing only as X or raw LR remains an unqualified address. Identify the interrupt handler before attributing enclosing worker frames. [Stock interrupt and worker evidence](evidence/8155-dfeout-stock-writer-roots.md)

Build and exercise the callback regression with `QEMU_PLUGIN_INCLUDE="$A6400_QEMU_DIR/include/plugins" python -m unittest -v tests.test_dfeout_call_context`. It covers a wrong branch target, a live return in the required slot, a stale word in a neighboring slot, a genuine prior return and a target entry resuming on a second CPU. The observer never sends input or writes guest memory or registers.
