export const cloudMode = () => {
  if (process.env.VERCEL === "1" && process.env.SEQMO_BACKEND !== "gcp") throw new Error("Vercel requires the gcp backend");
  return process.env.SEQMO_BACKEND === "gcp";
};
export const serviceRole = () => process.env.SEQMO_SERVICE_ROLE ?? "dashboard";

export function required(key: string) {
  const value = process.env[key];
  if (!value) throw new Error(`Missing configuration: ${key}`);
  return value;
}
