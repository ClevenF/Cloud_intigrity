// Compile contracts/*.sol with the pinned solc and write build/contracts.json:
// for each contract its ABI, deployment bytecode and function selectors.
// The JSON is committed, so running the Python experiment needs only Ganache.
const fs = require("fs");
const path = require("path");
const solc = require("solc");

const dir = path.join(__dirname, "contracts");
const sources = {};
for (const name of fs.readdirSync(dir).filter((f) => f.endsWith(".sol")).sort()) {
  sources[name] = { content: fs.readFileSync(path.join(dir, name), "utf8") };
}

const input = {
  language: "Solidity",
  sources,
  settings: {
    optimizer: { enabled: true, runs: 200 },
    evmVersion: "shanghai",
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.methodIdentifiers"] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((e) => e.severity === "error");
for (const e of output.errors || []) console.error(e.formattedMessage);
if (errors.length) process.exit(1);

const out = { compiler: solc.version(), settings: input.settings, contracts: {} };
for (const file of Object.keys(output.contracts).sort()) {
  for (const [name, c] of Object.entries(output.contracts[file])) {
    out.contracts[name] = {
      source: file,
      abi: c.abi,
      bytecode: "0x" + c.evm.bytecode.object,
      selectors: c.evm.methodIdentifiers,
    };
  }
}
fs.mkdirSync(path.join(__dirname, "build"), { recursive: true });
fs.writeFileSync(path.join(__dirname, "build", "contracts.json"), JSON.stringify(out, null, 2) + "\n");
console.log(`compiled ${Object.keys(out.contracts).join(", ")} with solc ${out.compiler}`);
