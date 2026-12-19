"""Build SPDX 2.3 inventories and bind them to ClamAV release artifacts."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import quote, urlsplit
import uuid
import zipfile


def read_json(path):
    with Path(path).open(encoding="utf-8") as source:
        return json.load(source)


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
        ) as out:
            temp = Path(out.name)
            json.dump(value, out, indent=2, sort_keys=True)
            out.write("\n")
        os.replace(temp, path)
    finally:
        if temp is not None and temp.exists():
            temp.unlink()


def digest(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def safe_location(location):
    if not location:
        return "NOASSERTION"
    try:
        parsed = urlsplit(location)
    except ValueError:
        return "NOASSERTION"
    if (
        parsed.scheme in ("https", "http", "ftp")
        and parsed.hostname
        and parsed.username is None
        and not parsed.query
        and not parsed.fragment
        and not any(char.isspace() for char in location)
    ):
        return location
    return "NOASSERTION"


def package(spdx_id, name, version=None, location=None, source=None):
    item = {
        "SPDXID": spdx_id,
        "name": name,
        "downloadLocation": safe_location(location),
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
    }
    if version:
        item["versionInfo"] = version
    if source:
        item["sourceInfo"] = source
    return item


def edge(left, kind, right):
    return {"spdxElementId": left, "relationshipType": kind, "relatedSpdxElement": right}


def document(release, context):
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"ClamAV {release} ({context})",
        "documentNamespace": f"https://github.com/Cisco-Talos/clamav/spdx/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: ClamAV release SBOM generator"],
        },
        "documentDescribes": ["SPDXRef-ClamAV"],
        "packages": [package("SPDXRef-ClamAV", "ClamAV", release)],
        "relationships": [],
    }


def write_inventory(path, inventory):
    # CPack can rebuild the same configuration for each generator. Keep the
    # document identity stable when the inventory is unchanged.
    if Path(path).is_file():
        previous = read_json(path)
        comparison = {
            **inventory,
            "creationInfo": {**inventory["creationInfo"], "created": previous["creationInfo"]["created"]},
            "documentNamespace": previous["documentNamespace"],
        }
        if comparison == previous:
            return
    write_json(path, inventory)


def dep_document(path):
    data = read_json(path)
    if data.get("spdxVersion") != "SPDX-2.3":
        raise ValueError(f"Expected an SPDX 2.3 document at {path}")
    packages = {item["SPDXID"]: item for item in data["packages"]}
    if len(packages) != len(data["packages"]):
        raise ValueError(f"Duplicate SPDX package IDs in {path}")
    return data, packages


def append_components(out, items, relationships, prefix):
    ids = {}
    for count, item in enumerate(sorted(items, key=lambda entry: entry["SPDXID"]), start=1):
        old_id = item["SPDXID"]
        new_id = f"SPDXRef-{prefix}-{count}"
        ids[old_id] = new_id
        out["packages"].append({**item, "SPDXID": new_id})
    for relation in relationships:
        left = ids.get(relation["spdxElementId"])
        right = ids.get(relation["relatedSpdxElement"])
        if left and right:
            out["relationships"].append(edge(left, relation["relationshipType"], right))
    return ids


def capture_cargo(args):
    artifacts = []
    with subprocess.Popen(
        [args.cargo, *args.cargo_args, "--locked", "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as process:
        for line in process.stdout:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                sys.stdout.write(line)
                continue
            if entry.get("reason") == "compiler-artifact":
                artifacts.append(entry)
            elif entry.get("reason") == "compiler-message":
                sys.stdout.write(entry["message"].get("rendered") or "")
        status = process.wait()
    if status:
        return status
    metadata = subprocess.check_output(
        [args.cargo, "metadata", "--format-version=1", "--locked", "--offline",
         "--filter-platform", args.target],
        text=True,
    )
    write_json(args.output, {
        "target": args.target, "artifacts": artifacts, "metadata": json.loads(metadata),
        "rustc": subprocess.check_output([args.rustc, "-V"], text=True).strip(),
    })
    return 0


def cargo_package(pkg, spdx_id):
    source = pkg.get("source") or ""
    path = None
    origin = None
    if source.startswith("git+"):
        path = source[4:].split("?", 1)[0].split("#", 1)[0]
        if safe_location(path) != "NOASSERTION" and "#" in source:
            revision = source.rsplit("#", 1)[1]
            if re.fullmatch("[0-9a-fA-F]{40,64}", revision):
                origin = f"Git revision: {revision}"
    elif source == "registry+https://github.com/rust-lang/crates.io-index":
        path = "https://crates.io/crates/" + quote(pkg["name"], safe="")
    result = package(spdx_id, pkg["name"], pkg["version"], path, origin)
    if source == "registry+https://github.com/rust-lang/crates.io-index":
        result["externalRefs"] = [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": f"pkg:cargo/{quote(pkg['name'], safe='')}@{quote(pkg['version'], safe='')}",
        }]
    return result


def add_rust(out, reports):
    selected = {}
    relationships = set()
    toolchains = set()
    for report in reports:
        build = read_json(report)
        nodes = {node["id"]: node for node in build["metadata"]["resolve"]["nodes"]}
        packages = {pkg["id"]: pkg for pkg in build["metadata"]["packages"]}
        root = build["metadata"]["resolve"]["root"]
        if not root or packages[root]["name"] != "clamav_rust":
            raise ValueError(f"Unexpected Cargo root package in {report}")
        target = build["target"]
        compiled = {
            event["package_id"]
            for event in build["artifacts"]
            if not event["profile"]["test"]
            and not set(event["target"]["kind"]) & {"proc-macro", "custom-build"}
            and any(target in Path(name).parts for name in event["filenames"])
        }
        if root not in compiled:
            raise ValueError(f"No production ClamAV Rust library artifact in {report}")
        toolchains.add(build["rustc"])
        seen = set()
        pending = [root]
        while pending:
            item = pending.pop()
            if item in seen:
                continue
            seen.add(item)
            if item != root:
                selected[item] = packages[item]
            for dependency in nodes[item]["deps"]:
                child = dependency["pkg"]
                if child in compiled and any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                    relationships.add((None if item == root else item, child))
                    pending.append(child)

    ids = {item: f"SPDXRef-Cargo-{count}" for count, item in enumerate(sorted(selected), 1)}
    for item in ids:
        out["packages"].append(cargo_package(selected[item], ids[item]))
    for parent, child in sorted(relationships, key=lambda pair: (pair[0] or "", pair[1])):
        out["relationships"].append(edge(ids.get(parent, "SPDXRef-ClamAV"), "DEPENDS_ON", ids[child]))
    for index, toolchain in enumerate(sorted(toolchains), 1):
        spdx_id = f"SPDXRef-Rust-Std-{index}"
        out["packages"].append(package(spdx_id, "Rust standard library", toolchain.split()[1]))
        out["relationships"].append(edge("SPDXRef-ClamAV", "STATIC_LINK", spdx_id))


def add_native(out, native_paths, mussels_path, link_maps):
    sbom, packages = dep_document(mussels_path)
    root = Path(mussels_path).parent.resolve()
    manifest = read_json(root / "sbom.native.json")
    if manifest["sbomSha256"] != digest(mussels_path):
        raise ValueError("Mussels SBOM and native file manifest do not match")
    records = manifest["files"]
    # Check the actual archive members from the GNU and Apple link maps.
    # Match by basename first so a library from a stale bundle is rejected.
    archive_names = {Path(path).name for path in records if path.endswith(".a")}
    for link_map in link_maps:
        contents = Path(link_map).read_text(encoding="utf-8", errors="replace")
        archives = re.findall(r"^(?:\[\s*\d+\][ \t]+|[ \t]*)(/[^\n]*?\.a)\(", contents, re.MULTILINE)
        native_paths.extend(
            path for path in archives if Path(path).name in archive_names
        )
    selected = set()
    for path in native_paths:
        path = Path(path)
        try:
            name = path.resolve().relative_to(root).as_posix()
        except ValueError as exc:
            raise ValueError(f"Expected a library from the Mussels bundle, got {path}") from exc
        record = records.get(name)
        if not record or record["sha256"] != digest(path):
            raise ValueError(f"Library missing from or mismatched with Mussels manifest: {name}")
        selected.add(record["package"])
    ids = append_components(
        out, [packages[item] for item in selected], sbom.get("relationships", []), "Native"
    )
    for spdx_id in ids.values():
        out["relationships"].append(edge("SPDXRef-ClamAV", "DEPENDS_ON", spdx_id))


def add_vendored(out, names):
    # Versions identify the upstream code from which ClamAV's copy was derived.
    versions = {"libmspack": "0.11alpha", "UnRAR": "6.24"}
    for name in sorted(set(names)):
        spdx_id = f"SPDXRef-Vendored-{name}"
        out["packages"].append(
            package(spdx_id, name, versions.get(name), source="Vendored in the ClamAV source tree")
        )
        out["relationships"].append(edge("SPDXRef-ClamAV", "CONTAINS", spdx_id))


def compose(args):
    out = document(args.release, args.context)
    vendored, *native_paths = Path(args.selection).read_text(encoding="utf-8").splitlines()
    if args.mussels:
        native_paths = [path for path in native_paths if path]
        if args.windows_runtime:
            root = Path(args.mussels).parent.resolve()
            # The selected import libraries identify direct dependencies. DLLs
            # in the package account for runtime dependencies of those libraries.
            manifest = read_json(root / "sbom.native.json")
            dlls = {Path(item).name.casefold(): item for item in manifest["files"] if item.lower().endswith(".dll")}
            seen = set()
            pending = list(args.windows_runtime)
            while pending:
                path = Path(pending.pop()).resolve()
                if path in seen:
                    continue
                seen.add(path)
                if path.suffix.lower() not in (".exe", ".dll") or not path.is_file():
                    continue
                names = windows_imports(path, args.pe_linker)
                for name in names:
                    if name in dlls:
                        candidate = root / dlls[name]
                        native_paths.append(str(candidate))
                        pending.append(candidate)
        add_native(out, native_paths, args.mussels, args.link_maps)
    add_redistributables(out, args.redistributable)
    add_rust(out, args.rust)
    add_vendored(out, vendored.split())
    write_inventory(args.output, out)


def source_archive(args):
    release = re.fullmatch(r"clamav-(.+)\.tar\.gz", Path(args.archive).name)
    if not release:
        raise ValueError(f"Expected a ClamAV source tarball, got {args.archive}")
    out = document(release[1], "source")
    metadata = read_json(args.metadata)
    crates = defaultdict(list)
    for pkg in metadata["packages"]:
        if pkg.get("source"):
            crates[pkg["name"]].append(pkg)
            crates[f'{pkg["name"]}-{pkg["version"]}'].append(pkg)
    entries = set()
    vendored = set()
    with tarfile.open(args.archive, "r:*") as archive:
        for member in archive:
            parts = Path(member.name).parts[1:]
            if member.isfile() and len(parts) == 4 and parts[:2] == (".cargo", "vendor") and parts[3] == "Cargo.toml":
                entries.add(parts[2])
            if parts == ("libclamav", "yara_exec.c"):
                vendored.add("YARA")
            elif parts == ("libclamav", "7z", "LzmaDec.c"):
                vendored.add("LZMA-SDK")
            elif parts and parts[0] in ("libclamunrar", "libclammspack"):
                vendored.add({"libclamunrar": "UnRAR", "libclammspack": "libmspack"}[parts[0]])
    if not entries:
        raise ValueError("Official source archive has no vendored Cargo packages")
    selected = {}
    for entry in sorted(entries):
        candidates = crates[entry]
        if len(candidates) != 1:
            raise ValueError(f"Cannot identify vendored crate {entry}")
        selected[candidates[0]["id"]] = candidates[0]
    ids = {}
    for index, pkg_id in enumerate(sorted(selected), 1):
        ids[pkg_id] = spdx_id = f"SPDXRef-Vendored-Cargo-{index}"
        out["packages"].append(cargo_package(selected[pkg_id], spdx_id))
        out["relationships"].append(edge("SPDXRef-ClamAV", "CONTAINS", spdx_id))
    for node in metadata["resolve"]["nodes"]:
        if node["id"] in ids:
            for dependency in node["deps"]:
                if dependency["pkg"] in ids:
                    out["relationships"].append(edge(ids[node["id"]], "DEPENDS_ON", ids[dependency["pkg"]]))
    add_vendored(out, vendored)
    output = Path(str(args.archive) + ".spdx.json")
    write_inventory(output, out)
    bind_artifact(args.archive, output)


def windows_imports(path, linker):
    """Return DLL import names using the Visual Studio binary inspection tool."""
    command = [linker, "/dump"] if linker else ["dumpbin"]
    output = subprocess.check_output([*command, "/dependents", str(path)], text=True)
    return {
        line.strip().casefold() for line in output.splitlines()
        if re.fullmatch(r"\s+[^\s:]+\.dll\s*", line, re.IGNORECASE)
    }


def add_redistributables(out, paths):
    for index, path in enumerate(sorted(set(paths)), 1):
        if not Path(path).is_file():
            raise ValueError(f"Missing Windows redistributable: {path}")
        version = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "(Get-Item -LiteralPath $env:CLAMAV_SBOM_PE).VersionInfo.FileVersion"],
            text=True, env={**os.environ, "CLAMAV_SBOM_PE": path},
        ).strip()
        target = f"SPDXRef-Redistributable-{index}"
        item = package(target, Path(path).name, version)
        item["checksums"] = [{"algorithm": "SHA256", "checksumValue": digest(path)}]
        out["packages"].append(item)
        out["relationships"].append(edge("SPDXRef-ClamAV", "CONTAINS", target))


def bind_artifact(artifact, sbom):
    doc, _ = dep_document(sbom)
    companion = Path(str(artifact) + ".spdx.json")
    content = Path(sbom).read_bytes()
    if Path(artifact).suffix.lower() in (".zip", ".deb", ".rpm", ".pkg", ".msi"):
        verify_payload(Path(artifact).resolve(), content)
    if companion.resolve() != Path(sbom).resolve():
        companion.write_bytes(content)
    write_json(str(artifact) + ".sbom-digests.json", {
        "artifact": Path(artifact).name,
        "artifactSha256": digest(artifact),
        "sbom": companion.name,
        "sbomSha256": digest(companion),
        "documentNamespace": doc["documentNamespace"],
    })


def verify_payload(artifact, expected):
    """Verify the SBOM copied by the installer or archive generator."""
    suffix = artifact.suffix.lower()
    if suffix == ".zip":
        with zipfile.ZipFile(artifact) as archive:
            matches = [name for name in archive.namelist() if Path(name).name == "sbom.spdx.json"]
            if len(matches) == 1 and archive.read(matches[0]) == expected:
                return
    else:
        with tempfile.TemporaryDirectory(prefix="clamav-package-") as temp:
            directory = Path(temp)
            if suffix == ".deb":
                subprocess.run(["dpkg-deb", "-x", str(artifact), temp], check=True)
            elif suffix == ".rpm":
                with subprocess.Popen(["rpm2cpio", str(artifact)], stdout=subprocess.PIPE) as rpm:
                    subprocess.run(["cpio", "-id", "--quiet", "--no-absolute-filenames"],
                                   cwd=directory, stdin=rpm.stdout, check=True)
                    if rpm.wait() != 0:
                        raise ValueError(f"Could not read RPM contents: {artifact}")
            elif suffix == ".pkg":
                subprocess.run(["pkgutil", "--expand-full", str(artifact), str(directory / "pkg")],
                               check=True)
            elif suffix == ".msi":
                subprocess.run(["msiexec.exe", "/a", str(artifact), "/qn", "/norestart",
                                f"TARGETDIR={directory}"], check=True)
            matches = list(directory.rglob("sbom.spdx.json"))
            if len(matches) == 1 and matches[0].read_bytes() == expected:
                return
    raise ValueError(f"Embedded SBOM in {artifact.name} does not match its companion")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    cargo = commands.add_parser("cargo")
    cargo.add_argument("output")
    cargo.add_argument("target")
    cargo.add_argument("rustc")
    cargo.add_argument("cargo")
    cargo.add_argument("cargo_args", nargs=argparse.REMAINDER)
    build = commands.add_parser("compose")
    build.add_argument("--release", required=True)
    build.add_argument("--context", required=True)
    build.add_argument("--selection", required=True)
    build.add_argument("--mussels")
    build.add_argument("--link-maps", nargs="+", default=[])
    build.add_argument("--windows-runtime", nargs="+", default=[])
    build.add_argument("--pe-linker")
    build.add_argument("--redistributable", nargs="+", default=[])
    build.add_argument("--rust", nargs="+", required=True)
    build.add_argument("--output", required=True)
    source = commands.add_parser("source")
    source.add_argument("archive")
    source.add_argument("metadata")
    bind = commands.add_parser("bind")
    bind.add_argument("sbom")
    bind.add_argument("artifacts", nargs="+")
    args = parser.parse_args()
    try:
        if args.command == "cargo":
            return capture_cargo(args)
        if args.command == "compose":
            compose(args)
        elif args.command == "source":
            source_archive(args)
        else:
            for artifact in args.artifacts:
                bind_artifact(artifact, args.sbom)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"ClamAV SBOM: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
