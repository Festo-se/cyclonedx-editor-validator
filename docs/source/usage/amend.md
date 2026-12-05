---
render_macros: true
---

# amend

The amend command adds missing information that can be generated automatically to an existing SBOM.
Its functionality is split into several [operations](#operations).

{{ cli("amend", description=False) }}

!!! note
    Operations run in the order specified with `--operation`. If multiple operations are selected,
    place operations that provide input to another operation first.

## Examples

```bash
# Run all default operations on an SBOM.
cdx-ev amend bom.json

# Run only the default-author and add-bom-ref operations.
cdx-ev amend --operation default-author --operation add-bom-ref bom.json

# Run the add-license-text operation. License texts are stored in a directory named 'license_texts'.
# Afterwards, run the delete-ambiguous-licenses operation.
cdx-ev amend --operation add-license-text --license-dir ./license_texts bom.json --output bom.json
cdx-ev amend --operation delete-ambiguous-licenses bom.json

# Build hierarchical bom-refs from nested components.
cdx-ev amend --operation hierarchical-bom-refs bom.json

# Add missing bom-refs first, then build the hierarchy in the same run.
cdx-ev amend --operation add-bom-ref --operation hierarchical-bom-refs bom.json
```

## Operations

If no `--operation` is given, all operations marked *(default)* run.

{{ amend_operations() }}

### add-bom-ref

{{ amend_operation("add-bom-ref") }}

### add-license-text

{{ amend_operation("add-license-text") }}

You can use this operation, for instance, in workflows where SBOMs are created or edited by hand - so a clutter-free JSON is preferred - then, in a last step, full texts are inserted using this operation.

License texts are inserted only if:

- The license has a `name` field.
- The license has no `id` field.
- The license has no or an empty `text.content` field.
- A matching file is found.

You must provide one file per license text in a flat directory. The stem of the filename, that is everything up to the extension (i.e., up to but not including the last period), must match the license name specified in the SBOM.

#### Example

Given this license in the input SBOM:

```json
{
    "license": {
        "name": "My license"
    }
}
```

the operation would search the full license text in any file named `My license`, `My license.txt`, `My license.md`, or any other extension.
However, the file `My license.2.txt` would be disregarded, because its stem (`My license.2`) doesn't match the license name.

### compositions

{{ amend_operation("compositions") }}

### default-author

{{ amend_operation("default-author") }}

### delete-ambiguous-licenses

{{ amend_operation("delete-ambiguous-licenses") }}

### hierarchical-bom-refs

{{ amend_operation("hierarchical-bom-refs") }}

This operation follows structural containment expressed by a component's `components` array.
It does not infer hierarchy from `dependencies` and does not place ordinary top-level
`components` beneath `metadata.component`.

For example, these nested component references:

```json
{
    "bom-ref": "module-a",
    "components": [
        {
            "bom-ref": "library-b",
            "components": [
                {"bom-ref": "application-c"}
            ]
        }
    ]
}
```

become:

```json
{
    "bom-ref": "module-a",
    "components": [
        {
            "bom-ref": "module-a/library-b",
            "components": [
                {"bom-ref": "module-a/library-b/application-c"}
            ]
        }
    ]
}
```

The operation has the following behavior:

- Top-level component bom-refs remain unchanged.
- Nesting is processed recursively at any depth in the top-level `components` tree.
  The `metadata.component` tree is skipped.
- Every bom-ref is treated as an opaque string. Values such as `1`, arbitrary words, UUIDs, and
  PURLs are preserved in full and are never parsed as path segments.
- Running the operation repeatedly prepends the hierarchy repeatedly. The operation cannot infer
  from an opaque bom-ref whether a prefix was added by an earlier run.
- Internal references defined by the supported CycloneDX 1.2 through 1.7 specifications are
  updated recursively. This includes dependency, composition, vulnerability, annotation,
  evidence, declaration, requirement, formulation, cryptography, patent, and citation links.
  Unrelated strings and external reference URLs are not changed.
- Every `bom-ref` in the document participates in collision detection, not only component
  bom-refs. A generated path that conflicts with any existing bom-ref receives an incrementing
  suffix such as `-1`.
- The separator between parent and child refs can be configured with `--separator`; it defaults
  to `/`.
- When used together with `add-bom-ref`, place `add-bom-ref` first so generated refs are also
  included in the hierarchy.
- A component without a bom-ref, or whose parent has no bom-ref, cannot be adjusted. The operation
  logs this at INFO level, leaves that relationship unchanged, and continues with the remaining
  component tree.
- Run `add-bom-ref` in a separate amend invocation before this operation if missing bom-refs
  should be generated. Operation ordering within one amend invocation cannot provide this order.

The operation is not enabled by default because changing bom-refs can affect systems outside the
SBOM that refer to the old values.

### infer-supplier

{{ amend_operation("infer-supplier") }}

### license-name-to-id

{{ amend_operation("license-name-to-id") }}
