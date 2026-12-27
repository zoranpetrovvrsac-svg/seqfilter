# Using seqfilter with log shippers

For AWS CloudTrail, Microsoft Entra ID and Microsoft 365, see [docs/cloud.md](../docs/cloud.md).

Three ways, fastest first. All keep exactly the records the filter selects.

| Way | Speed | When to use |
| --- | --- | --- |
| In front of the shipper, as a pipe | native: 1.7 GB/s per core on JSON logs | you control how logs reach the shipper |
| Inside Vector, as its source (`exec`) | native | Vector pipelines |
| Inside Fluent Bit, as a WASM filter | limited by Fluent Bit's WASM interface | you need numeric ranges, AND/OR/NOT or nested keys that Fluent Bit's `grep` filter cannot express |

## 1. As a pipe

Matches are passed on as they arrive, so it works on live input:

```sh
tail -F /var/log/app.jsonl | seqfilter --json "level = 'error' AND http.status >= 500" | your-shipper
```

## 2. Vector

`vector.toml` runs seqfilter as Vector's source and decodes its output as JSON:

```toml
[sources.app]
type = "exec"
mode = "streaming"
command = ["sh", "-c", "tail -n +1 -F /var/log/app.jsonl | seqfilter --json \"level = 'error' AND http.status >= 500\""]
decoding.codec = "json"

[sinks.out]
type = "file"
inputs = ["app"]
path = "/var/log/filtered.jsonl"
encoding.codec = "json"
```

Tested with Vector 0.63.0: the sink received exactly the 125 matching records of the
20,000-record test file.

## 3. Fluent Bit (filter_wasm)

Build the plugin (needs the [WASI SDK](https://github.com/WebAssembly/wasi-sdk); set
`WASI_SDK_PATH` if it is not in `/opt/wasi-sdk`):

```sh
seqfilter --json --fluent-bit errors.wasm "level = 'error' AND http.status >= 500"
```

It prints the configuration block:

```ini
[FILTER]
    Name            wasm
    Match           *
    Wasm_Path       /path/to/errors.wasm
    Function_Name   seqfilter_filter
    Event_Format    json
    Accessible_Paths .
```

Tested with Fluent Bit 5.2.1 built from source: on a 20,000-record file and four filters
(nested keys, escaped text, OR, missing fields) it kept exactly the records the seqfilter
command line selects.

Cost, measured on 500,000 records (CPU seconds for the whole Fluent Bit run, tail input
with the JSON parser, counter output):

| Fluent Bit setup | CPU |
| --- | --- |
| no filter | 1.34 s |
| WASM filter that does nothing | 2.23 s |
| seqfilter WASM filter | 3.68 s |
| built-in `grep` filter | 1.18 s |

Fluent Bit converts every record to JSON for a WASM filter and runs the module in its
WebAssembly interpreter, so the plugin is slower than `grep`. Use it for conditions
`grep` cannot express: `grep` matches regular expressions on text, so a test such as
`http.status >= 500` on a numeric field selected no records in our test. For volume, put
seqfilter in front of Fluent Bit (way 1) instead.
