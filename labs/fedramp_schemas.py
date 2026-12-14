"""Provision pinned public schema files and validate evidence without remote references."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import urlopen

SCHEMAS = {
    "sdr": {
        "url": "https://www.fedramp.gov/schemas/fedramp-security-decision-record-schema-2026-06-24.json",
        "sha256": "0bd2d1699d5f4d263a69123ef04ec1b68e98ae5b3221a681ece2e419d4c8ff70",
        "file": "fedramp-security-decision-record-schema-2026-06-24.json"
    },
    "common": {
        "url": "https://www.fedramp.gov/schemas/fedramp-common-definitions-schema-2026-06-24.json",
        "sha256": "19dd37691779171f745ab887444f3604287006af78d261ad76c0cf2dd718e16d",
        "file": "fedramp-common-definitions-schema-2026-06-24.json"
    },
    "oscal": {
        "url": "https://github.com/usnistgov/OSCAL/releases/download/v1.1.3/oscal_component_schema.json",
        "sha256": "9bde069f8f65ec82ea626348cc40ae5d42b0f74c1a2a8b9289a1604bf521a15c",
        "file": "oscal_component_schema.json"
    }
}


def checked_bytes(key, raw):
    actual = sha256(raw).hexdigest()
    if actual != SCHEMAS[key]["sha256"]:
        raise ValueError(f"Unexpected {key} schema digest: {actual}")
    return raw


def fetch(directory):
    """Fetch public inputs only. Check every file before writing any of them."""
    downloaded = {}
    for key, source in SCHEMAS.items():
        with urlopen(source["url"], timeout=30) as response:
            downloaded[key] = checked_bytes(key, response.read(1_000_001))
    directory.mkdir(parents=True, exist_ok=True)
    for key, raw in downloaded.items():
        (directory / SCHEMAS[key]["file"]).write_bytes(raw)


def validators(directory):
    import regex
    from jsonschema import FormatChecker, ValidationError
    from jsonschema.validators import extend, validator_for
    from referencing import Registry, Resource

    schemas = {
        key: json.loads(checked_bytes(key, (directory / source["file"]).read_bytes()))
        for key, source in SCHEMAS.items()
    }
    registry = Registry().with_resource(
        schemas["common"]["$id"], Resource.from_contents(schemas["common"])
    )
    formats = FormatChecker(formats=["uri", "uri-reference", "date", "date-time", "uuid"])
    # NIST uses Unicode property escapes in a Draft 7 pattern. Python's
    # standard re engine cannot parse them, so keep the schema bytes intact
    # and use a Unicode-aware engine for its pattern keyword and regex format.
    oscal_schema_formats = FormatChecker()

    @oscal_schema_formats.checks("regex", raises=regex.error)
    def valid_regex(pattern):
        return not isinstance(pattern, str) or bool(regex.compile(pattern))

    def validate_pattern(validator, pattern, instance, schema):
        if validator.is_type(instance, "string") and regex.search(pattern, instance) is None:
            yield ValidationError(f"{instance!r} does not match {pattern!r}")

    result = {}
    for key in ("sdr", "oscal"):
        schema = schemas[key]
        validator = validator_for(schema)
        if key == "oscal":
            validator.check_schema(schema, format_checker=oscal_schema_formats)
            validator = extend(validator, {"pattern": validate_pattern})
        else:
            validator.check_schema(schema)
        result[key] = validator(schema, registry=registry, format_checker=formats)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    fetch(args.directory)
    for key, source in SCHEMAS.items():
        print(key, source["sha256"], source["url"])


if __name__ == "__main__":
    main()
