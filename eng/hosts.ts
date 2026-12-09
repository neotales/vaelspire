import { checkHostsFile, formatHostsBlock, logOk, logWarn } from "./lib/standup.ts";

const status = checkHostsFile();
console.log("# Local Vaelspire compose proxy domains for /etc/hosts:");
console.log(formatHostsBlock());

if (status.missing.length === 0) {
  logOk("All *.vaelspire.local domains are already present in /etc/hosts.");
} else {
  logWarn(`Missing in /etc/hosts: ${status.missing.join(", ")}`);
  console.log("# Run manually to append cleanly:");
  console.log(`# printf '%s\\n' '${formatHostsBlock()}' | sudo tee -a /etc/hosts`);
}
