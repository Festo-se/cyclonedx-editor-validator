---
render_macros: true
---

# vex

This command provides different operations on VEX/SBOM files with embedded vulnerabilities.

{{ cli("vex", commands_link="#{}") }}

## list

{{ cli("vex list") }}

This subcommand returns a list of all vulnerabilities inside the input file, one per line, with the columns separated by `|`. The `--schema` option selects the columns:

- `--schema default` (default) returns:

    ```text
    ID|RefID|CWEs|CVSS-Severity|Status|Published|Updated|Description
    CVE-1012-0001|-|-|CVSSv31:9.8(critical),CVSSv2:7.5(high)|exploitable|1012-01-01T01:01Z|1012-02-04T12:24Z|some description of a vulnerability
    CVE-1013-0002|-|-|CVSSv31:7.2(high)|not_affected|1013-01-01T01:02Z|1013-03-02T12:24Z|some description of a vulnerability 2
    CVE-1013-0003|-|-|CVSSv31:7.2(high)|exploitable|1013-01-01T01:02Z|1013-03-02T12:24Z|some description of a vulnerability 3
    ```

- `--schema lightweight` returns:

    ```text
    ID|RefID
    CVE-1012-0001|-
    CVE-1013-0002|-
    CVE-1013-0003|-
    ```

Missing values are written as `-`. The `--format` option doesn't change the content of the list. It determines the file extension (`.csv` by default or `.txt`) when `--output` points to an existing directory and the filename is generated.

Example:

```bash
# Write all vulnerabilities to vulnerabilities.csv
cdx-ev vex list input_file.json --schema default --output vulnerabilities.csv

# Write only the vulnerability IDs to a generated .txt file in the existing directory reports
cdx-ev vex list input_file.json --schema lightweight --format txt --output reports/
```

## trim

{{ cli("vex trim") }}

This subcommand returns a JSON file which contains only the vulnerabilities matching a key-value pair. Both `--key` and `--value` are required. The key is also searched in nested objects of a vulnerability, e.g. `--key state` matches `analysis.state`.

Example:

```bash
# Write all vulnerabilities with the analysis state "not_affected" to a new file
cdx-ev vex trim input_file.json --key state --value not_affected --output not_affected_vex.json
```

## search

{{ cli("vex search") }}

This subcommand searches a file for a specific vulnerability based on its ID. The command returns a JSON file.

Example:

```bash
# Write the vulnerability with the ID CVE-1013-0002 to a new file
cdx-ev vex search input_file.json CVE-1013-0002 --output searched_vul.json
```

## extract

{{ cli("vex extract") }}

This subcommand extracts all vulnerabilities from an SBOM file and returns it as a VEX file in JSON format.

Example:

```bash
# Write all vulnerabilities of the SBOM to a new VEX file
cdx-ev vex extract input_file.json --output vex.json
```
