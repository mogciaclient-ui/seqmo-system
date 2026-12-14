import { vercelConfigErrors } from "../config/vercel-runtime.mjs";
const errors = vercelConfigErrors(process.env);
if (errors.length) {
  console.error(errors.join("\n"));
  process.exitCode = 1;
} else console.log("Vercel configuration is valid (values hidden; remote connectivity not checked).");
