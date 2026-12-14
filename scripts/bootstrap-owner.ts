import { firebaseAuth } from "../src/cloud/clients.ts";
import { required } from "../src/cloud/config.ts";
import { changeMember, safeId } from "../src/cloud/organizations.ts";

const [org, name, email, option, ...extra] = process.argv.slice(2);
if (extra.length || (option && option !== "--operator") || !org || !safeId(org) || !name || name.length > 100 || !email) {
  console.error('Usage: GOOGLE_CLOUD_PROJECT=project npm run bootstrap:owner -- org-id "Organization name" owner@example.com [--operator]');
  process.exit(2);
}
if (process.env.FIRESTORE_EMULATOR_HOST || process.env.FIREBASE_AUTH_EMULATOR_HOST) {
  console.error("Unset the emulator endpoints before running the production bootstrap.");
  process.exit(2);
}
const user = await firebaseAuth().getUserByEmail(email);
if (user.disabled) {
  throw new Error("The Firebase account must be enabled.");
}
await changeMember(org, user.uid, "Owner", "bootstrap", { name, audience: option === "--operator" ? "operator" : "customer" });
console.log(`Owner access saved for ${org} in ${required("GOOGLE_CLOUD_PROJECT")}.`);
