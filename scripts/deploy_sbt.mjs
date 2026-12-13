import fs from "fs";
import path from "path";
import { ethers } from "ethers";
import dotenv from "dotenv";

dotenv.config();

const rpcUrl = process.env.RPC_URL || process.env.INFURA_URL || "http://127.0.0.1:8545";
const privateKey = process.env.ADMIN_PRIVATE_KEY || process.env.PRIVATE_KEY;

if (!privateKey) {
  throw new Error("Missing ADMIN_PRIVATE_KEY in .env");
}

// Note: Requires compiling AnimusSoulboundCert.sol first via `npx hardhat compile` or Remix
const artifactPath = path.resolve(
  "artifacts/contracts/AnimusSoulboundCert.sol/AnimusSoulboundCert.json"
);

if (!fs.existsSync(artifactPath)) {
  throw new Error(
    `Artifact not found at ${artifactPath}. Run 'npx hardhat compile' first.`
  );
}

async function main() {
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const wallet = new ethers.Wallet(privateKey, provider);

  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, wallet);
  const contract = await factory.deploy();
  await contract.waitForDeployment();

  const address = await contract.getAddress();

  fs.writeFileSync("contract_abi.json", JSON.stringify(artifact.abi, null, 2));
  fs.mkdirSync("deploy", { recursive: true });
  fs.writeFileSync(
    path.join("deploy", "deployed_contract.json"),
    JSON.stringify({ address, abi: artifact.abi, network: rpcUrl }, null, 2)
  );

  console.log("AnimusSoulboundCert deployed to:", address);
  console.log("Owner address:", wallet.address);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});