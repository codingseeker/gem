import hashlib
import json
import os

from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.block import BasicBlockModel


MAX_OBSERVATIONS = 100000
MAX_SYMBOLS = 50000
MAX_REFERENCES = 50000
MAX_DECOMPILED_CHARS = 8192


def fail(message):
    printerr(message)
    raise RuntimeError(message)


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def address_text(address):
    return "0x%x" % int(address.getOffset())


def address_number(address):
    return int(address.getOffset())


def observation_base(observation_id, observation_type, value, address, size, function_name, detail):
    return {
        "observation_id": observation_id,
        "sample_sha256": sample_sha256,
        "observation_type": observation_type,
        "custom_type": None,
        "value": value,
        "raw_value": value,
        "normalized_value": None,
        "attributes": {},
        "locations": [{
            "file_offset": None,
            "virtual_address": address_number(address) if address is not None else None,
            "rva": None,
            "size": int(size) if size is not None else None,
            "section": None,
            "function": function_name,
            "artifact_sha256": None,
            "detail": detail,
        }],
        "confidence": "medium",
        "verification_status": "observed",
        "limitations": [],
        "provenance": {
            "rule_id": None,
            "rule_name": None,
            "raw_source_ref": "ghidra:%s" % detail,
            "note": None,
        },
    }


script_args = getScriptArgs()
if len(script_args) < 2:
    fail("usage: ghidra_export.py <analysis-id> <output.json> [--include-decompiler]")

analysis_id = script_args[0]
output_path = script_args[1]
include_decompiler = "--include-decompiler" in script_args[2:]
if not analysis_id or len(analysis_id) > 128:
    fail("analysis ID must contain 1 to 128 characters")

executable_path = currentProgram.getExecutablePath()
if not executable_path or not os.path.isfile(executable_path):
    fail("Ghidra program executable path is unavailable or is not a regular file")

sample_sha256 = file_sha256(executable_path)
program_name = currentProgram.getName()
ghidra_version = str(Application.getApplicationVersion())
function_manager = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
reference_manager = currentProgram.getReferenceManager()
symbol_table = currentProgram.getSymbolTable()
block_model = BasicBlockModel(currentProgram)
function_iterator = function_manager.getFunctions(True)
observations = []
reference_count = 0
function_count = 0
symbol_count = 0
decompiler = None

if include_decompiler:
    decompiler = DecompInterface()
    decompiler.openProgram(currentProgram)

try:
    while function_iterator.hasNext():
        function = function_iterator.next()
        function_count += 1
        if len(observations) >= MAX_OBSERVATIONS:
            break

        entry = function.getEntryPoint()
        name = str(function.getName())
        size = int(function.getBody().getNumAddresses())
        function_observation = observation_base(
            "ghidra-function-%06d" % function_count,
            "function",
            name,
            entry,
            size,
            name,
            "function entry",
        )
        function_observation["attributes"] = {
            "function_role": "definition",
            "entry_address": address_text(entry),
            "size_bytes": size,
            "external": bool(function.isExternal()),
            "thunk": bool(function.isThunk()),
            "calling_convention": str(function.getCallingConventionName()),
            "signature": str(function.getSignature().getPrototypeString(True, True)),
        }
        blocks = block_model.getCodeBlocksContaining(function.getBody(), monitor)
        block_addresses = []
        while blocks.hasNext():
            block_addresses.append(blocks.next())
        block_addresses.sort(key=lambda block: int(block.getFirstStartAddress().getOffset()))
        block_indexes = dict((int(block.getFirstStartAddress().getOffset()), index) for index, block in enumerate(block_addresses))
        graph_edges = set()
        for block_index, block in enumerate(block_addresses):
            destinations = block.getDestinations(monitor)
            while destinations.hasNext():
                destination = destinations.next().getDestinationBlock()
                if destination is not None:
                    destination_index = block_indexes.get(int(destination.getFirstStartAddress().getOffset()))
                    if destination_index is not None:
                        graph_edges.add((block_index, destination_index))
        edge_list = sorted(list(graph_edges))
        graph_bytes = json.dumps({"block_count": len(block_addresses), "edges": edge_list}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        function_observation["attributes"].update({
            "basic_block_count": len(block_addresses),
            "control_flow_edge_count": len(edge_list),
            "control_flow_fingerprint": hashlib.sha256(graph_bytes).hexdigest(),
        })
        observations.append(function_observation)

        if include_decompiler and decompiler is not None and not function.isExternal():
            try:
                result = decompiler.decompileFunction(function, 30, monitor)
                if result is not None and result.decompileCompleted():
                    decompiled = str(result.getDecompiledFunction().getC())
                    encoded = decompiled.encode("utf-8", "replace")
                    clipped = decompiled[:MAX_DECOMPILED_CHARS]
                    decompiler_observation = observation_base(
                        "ghidra-decompiler-%06d" % function_count,
                        "function",
                        "decompiler output for %s" % name,
                        entry,
                        size,
                        name,
                        "decompiler output",
                    )
                    decompiler_observation["raw_value"] = clipped
                    decompiler_observation["attributes"] = {
                        "function_role": "decompiler",
                        "decompiled_text": clipped,
                        "decompiled_text_truncated": len(decompiled) > MAX_DECOMPILED_CHARS,
                        "decompiled_text_sha256": hashlib.sha256(encoded).hexdigest(),
                    }
                    observations.append(decompiler_observation)
                else:
                    diagnostic = observation_base(
                        "ghidra-decompiler-error-%06d" % function_count,
                        "diagnostic",
                        "decompilation failed for %s" % name,
                        entry,
                        None,
                        name,
                        "decompiler diagnostic",
                    )
                    diagnostic["confidence"] = "uncertain"
                    diagnostic["verification_status"] = "unverified"
                    diagnostic["attributes"] = {
                        "level": "warning",
                        "message": str(result.getErrorMessage()) if result is not None else "no result",
                    }
                    observations.append(diagnostic)
            except Exception as error:
                diagnostic = observation_base(
                    "ghidra-decompiler-error-%06d" % function_count,
                    "diagnostic",
                    "decompilation failed for %s" % name,
                    entry,
                    None,
                    name,
                    "decompiler diagnostic",
                )
                diagnostic["confidence"] = "uncertain"
                diagnostic["verification_status"] = "unverified"
                diagnostic["attributes"] = {"level": "warning", "message": str(error)}
                observations.append(diagnostic)

        instructions = listing.getInstructions(function.getBody(), True)
        while instructions.hasNext() and reference_count < MAX_REFERENCES:
            instruction = instructions.next()
            for reference in reference_manager.getReferencesFrom(instruction.getAddress()):
                reference_count += 1
                if len(observations) >= MAX_OBSERVATIONS:
                    break
                destination = reference.getToAddress()
                reference_type = str(reference.getReferenceType().getName())
                reference_text = "%s -> %s" % (address_text(instruction.getAddress()), address_text(destination))
                reference_observation = observation_base(
                    "ghidra-reference-%06d" % reference_count,
                    "function",
                    reference_text,
                    instruction.getAddress(),
                    None,
                    name,
                    "function reference",
                )
                primary_symbol = symbol_table.getPrimarySymbol(destination)
                target_name = str(primary_symbol.getName()) if primary_symbol is not None else None
                if target_name is not None and reference.getReferenceType().isCall():
                    function_observation["attributes"].setdefault("call_targets", []).append(target_name)
                reference_observation["attributes"] = {
                    "function_role": "reference",
                    "function_entry_address": address_text(entry),
                    "from_address": address_text(instruction.getAddress()),
                    "to_address": address_text(destination),
                    "reference_type": reference_type,
                    "target_symbol": str(primary_symbol.getName()) if primary_symbol is not None else None,
                }
                observations.append(reference_observation)

    symbols = currentProgram.getSymbolTable().getAllSymbols(True)
    while symbols.hasNext() and symbol_count < MAX_SYMBOLS and len(observations) < MAX_OBSERVATIONS:
        symbol = symbols.next()
        symbol_count += 1
        address = symbol.getAddress()
        value = str(symbol.getName())
        symbol_observation = observation_base(
            "ghidra-symbol-%06d" % symbol_count,
            "symbol",
            value,
            address,
            None,
            None,
            "symbol address",
        )
        symbol_observation["attributes"] = {
            "symbol_type": str(symbol.getSymbolType()),
            "source_type": str(symbol.getSource()),
            "primary": bool(symbol.isPrimary()),
            "external": bool(symbol.isExternal()),
        }
        observations.append(symbol_observation)
finally:
    if decompiler is not None:
        decompiler.dispose()

configuration = {
    "adapter": "gem-ghidra-export-v1",
    "include_decompiler": include_decompiler,
    "function_count": function_count,
    "symbol_count": symbol_count,
    "reference_count": reference_count,
    "program_name": str(program_name),
}
bundle = {
    "schema_version": 1,
    "analysis": {
        "analysis_id": analysis_id,
        "sample_sha256": sample_sha256,
        "source": {
            "kind": "tool",
            "name": "ghidra",
            "version": ghidra_version,
            "analyst": None,
            "command_or_method": "GEM Ghidra export adapter v1",
            "configuration": configuration,
        },
        "created_at_unix": None,
        "notes": None,
    },
    "sample": None,
    "artifacts": [],
    "observations": observations,
    "relationships": [],
}

with open(output_path, "w") as output:
    output.write(json.dumps(bundle, sort_keys=True, indent=2))
    output.write("\n")
println("GEM Ghidra evidence exported: %s observations=%d sample=%s" % (output_path, len(observations), sample_sha256))
