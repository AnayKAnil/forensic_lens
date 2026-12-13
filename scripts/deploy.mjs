import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import hre from "hardhat";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, "..");

async function main() {
  const adminAddress = "0x8626f6940e2eb28930efb4cef49b2d1f2c9c1199";

  // Hardhat 3 network connection
  const connection = await hre.network.connect();
  const { ethers } = connection;

  const signer = await ethers.getSigner(adminAddress);
  const Factory = await ethers.getContractFactory("AnimusSoulboundCert", signer);
  const contract = await Factory.deploy();
  await contract.waitForDeployment();

  const address = await contract.getAddress();
  const artifact = await hre.artifacts.readArtifact("AnimusSoulboundCert");

  fs.writeFileSync(
    path.join(rootDir, "contract_abi.json"),
    JSON.stringify(artifact.abi, null, 2)
  );

  const deployDir = path.join(rootDir, "deploy");
  fs.mkdirSync(deployDir, { recursive: true });
  fs.writeFileSync(
    path.join(deployDir, "deployed_contract.json"),
    JSON.stringify(
      {
        address,
        abi: artifact.abi,
        network: connection.networkName || "localhost",
      },
      null,
      2
    )
  );

  console.log("AnimusSoulboundCert deployed to:", address);
  console.log("Owner:", adminAddress);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});