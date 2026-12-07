# E2468 — Zero-key noise-reduction curve selection

Both ordinary stock CalcSk callers can form a zero key at request +0x70 from a zero input halfword at the observed producer boundary. For each of the 206 cases per stock extract, this replay verifies both a direct numerical return and a return through the original BL. E2453 and E2465 cover positive keys. This record exercises zero explicitly, including the behavior of a constant knot axis.

The first caller copies object +0x22 through its request to SP+0x74. Its call at `0x6397eca0` uses profile 7, which selects the fixed bank. Each case produces 26 ordered writes and returns the initialized stack work-record address in r0. The second caller uses the default-key route from object +0x1e3e to SP+0x11c. Its call at `0x6397f1f2` uses profiles 0–6. Profiles 2 and 4 also select the fixed bank. For profiles 0, 1, 3, 5 and 6, the output halfwords at +0x20 and +0x22 come from the two curves. The latter is also the return value.

For key zero, the detail selector is zero when the low threshold at bank +0xc56 is zero. When that threshold is positive, the selector is one if the high threshold at +0xc58 is zero and two if it is positive. The second selector is one when the threshold at knot bank +0x66 is positive. The packaged thresholds are all zero. The test stages positive thresholds for the other selector cases.

| Knot axis | Endpoint selected at zero | Two output halfwords in the fixture |
| --- | --- | --- |
| Strictly increasing, smallest knot positive or zero | First | 850, 850 |
| Strictly decreasing, smallest knot positive or zero | Last | 1,690, 220 |
| Constant positive | First | 850, 850 |
| Constant zero | Last | 1,690, 220 |
| Packaged zero knots and coefficients | Output matches the stock bank | 0, 0 |

An unsigned zero key cannot fall strictly inside a positive-width interval of unsigned knots. The fixture varies the endpoint coefficients independently so the chosen endpoint is observable. Mixed repeated knots remain outside this evidence.

The producer slices carry four fields into each original call window: the profile, key and two selectors. Earlier register and field preparation follows E2465. The producer's second selector comparison starts with the key and threshold already in registers. Two intervening calls on the second path at `0x6397ee4e` and `0x6397f11e` remain outside the joined windows. The measurements establish conditional numerical reachability. Continuous caller execution, the alternative source routes and a physical zero-key source remain open.

Each extract reproduced 412 returns, 26 ordered output writes per return, the final output buffer, input preservation, SP and the saved registers. The verifier observed 174 of 216 local CalcSk instructions. The longest numerical window took 301 instructions under a cap of 512. The 616-byte S9R key `0x6397cfdc` already carries E2453 **DECOMPILED** on `44766014`. This record adds numerical coverage and zero grade changes.

## Reproduction

Save the two Python fences from [E2465](2465-avcam-yc-noise-reduction-profile-producers.md) as `replay2465.py` and `calcsk_producer.py` under the temporary directory `PACKET`. Place the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) alongside them. Save the diff below as `zero-key.patch`. It changes the case selection, endpoint oracle and receipts while reusing the checked stock caller and numerical runner. The input verifier has SHA-256 `ff075ff894fa560cdee230c074ec29ca2049f09013be63f42fc2aa4838a1d26d`. The resulting `zero_key.py` has SHA-256 `e8b7771d708c75125a499f377905d5567a8b4e55f037a8d9bad1dbcb0ca2c120`.

Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. The verifier checks image SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and index logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Run with Python assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7 from the repository root.

```sh
patch -o "$PACKET/zero_key.py" "$PACKET/replay2465.py" "$PACKET/zero-key.patch"
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/zero_key.py" "$IMAGE_A" "$INDEX" > "$PACKET/sk-a.json"
python -B "$PACKET/zero_key.py" "$IMAGE_B" "$INDEX" > "$PACKET/sk-b.json"
cmp "$PACKET/sk-a.json" "$PACKET/sk-b.json"
```

The two JSON receipts have SHA-256 `503db6ffb24a3cc7c1e59da3158ba323b2b46bb7f3db3455bd4c5acadb7fbdff`.

## Zero-key fixture changes

```diff
--- replay2465.py
+++ zero_key.py
@@ -25,2 +24,0 @@
-    GNR: ((0x6397d9f2, 0x6397d9f8, 0x6397d440), (0x6397dbea, 0x6397dbf0, 0x6397d440),
-          (0x6397dd1c, 0x6397dd22, 0x6397d440)),
@@ -40,15 +38,5 @@
-    """Piecewise linear arithmetic with endpoint hold and nearest step."""
-    if knots[0] == knots[-1]:
-        return values[0] if key < knots[0] else values[-1]
-    ascending = knots[0] < knots[-1]
-    pairs = list(zip(knots, values, strict=True))
-    if not ascending:
-        pairs.reverse()
-    if key <= pairs[0][0]:
-        return pairs[0][1]
-    for (low, bottom), (high, top) in zip(pairs, pairs[1:]):
-        if key <= high:
-            span = high - low
-            step = ((key - low) * abs(top - bottom) + span // 2) // span
-            return bottom + (step if top >= bottom else -step)
-    return pairs[-1][1]
+    """Zero is either outside the nonnegative axis or an exact endpoint."""
+    assert key == 0
+    if len(set(knots)) == 1:
+        return values[-1] if knots[0] == 0 else values[0]
+    return values[knots.index(min(knots))]
@@ -181,3 +168,0 @@
-    gnr_layout = ((8, 1, 0x44c), (9, 1, 0x44d), (0, 1, 9), (1, 1, 10), (2, 1, 11),
-                  (4, 2, 0xc0), (0xa, 1, 0xc2), (0xb, 1, 0xc3), (0xc, 1, 0xf6),
-                  (0xd, 1, 0xf7), (0xe, 1, 0x150), (0xf, 1, 0x152))
@@ -186 +171,10 @@
-    styles = ("stock", "ascending", "descending")
+    styles = {
+        "stock": None,
+        "asc-above-zero": list(range(60, 420, 34)),
+        "asc-at-zero": list(range(0, 360, 34)),
+        "desc-above-zero": list(range(400, 40, -34)),
+        "desc-at-zero": list(range(340, -1, -34)),
+        "flat-at-zero": [0] * 11,
+        "flat-above-zero": [60] * 11,
+    }
+    cases = []
@@ -203,8 +196,0 @@
-        if style != "stock":
-            x = [101, 133, 188, 240]
-            if style == "descending":
-                x.reverse()
-            struct.pack_into("<4H", gnr, 0x456, *x)
-            gnr[0x448:0x44c] = bytes([15, 28, 99, 32])
-            for i, (_, size, src) in enumerate(gnr_layout, 1):
-                gnr[src:src + size] = (17 * i).to_bytes(size, "little")
@@ -212,2 +198,2 @@
-        if style != "stock":
-            skx[:] = struct.pack("<11H", *(range(400, 40, -34) if style == "descending" else range(60, 420, 34)))
+        if styles[style] is not None:
+            skx[:] = struct.pack("<11H", *styles[style])
@@ -221 +206,0 @@
-        keys = sorted({1, 1023, *(k + d for k in knots if k for d in (-1, 0, 1, 17))})
@@ -224,2 +209,3 @@
-            choices = product((0,), (0,), keys[:1]) if fixed else product(range(3), range(2), keys)
-            for detail, second, key in choices:
+            choices = [(0, 0)] if fixed or style == "stock" else product(range(3), range(2))
+            for detail, second in choices:
+                key = 0
@@ -245,0 +232,2 @@
+                args = (style, profile, detail, second, key)
+                record(SK, args, bytes(req), banks, None, expected, result)
@@ -249,2 +237,4 @@
-                    record(SK, (style, profile, detail, second, key), produced, banks, caller, expected, result)
-    result = {"image_sha256": IMAGE_SHA, "index_logical_sha256": index_digest, "output_sha256": outputs.hexdigest(), "entries": {}, "producer_slice_counts": dict(producer_counts)}
+                    record(SK, args, produced, banks, caller, expected, result)
+                cases.append({"case": args, "site": hex(callers[0][1]),
+                              "stores": expected, "r0": result})
+    result = {"image_sha256": IMAGE_SHA, "index_logical_sha256": index_digest, "output_sha256": outputs.hexdigest(), "cases": cases, "entries": {}, "producer_slice_counts": dict(producer_counts)}
```
