import { strict as assert } from "node:assert";
import { test } from "node:test";
import { can, roles, type Capability, type Role } from "../src/access.ts";

test("organization roles grant only their documented capabilities", () => {
  const capabilities: Capability[] = ["read", "respond", "configure", "members"];
  assert.deepEqual(roles.map(role => capabilities.filter(capability => can(role, capability))), [
    ["read", "respond", "configure", "members"],
    ["read", "respond", "configure"],
    ["read", "respond"],
    ["read"],
  ]);
  assert.equal(can("missing" as Role, "read"), false);
});

test("system grants restrict each capability and cannot elevate the organization role", async () => {
  const { canProject, canOrganization, parseSystemGrants } = await import("../src/access.ts");
  const limited = { role: "Admin" as const, systemGrants: { one: "Viewer" as const, two: "Admin" as const } };
  assert.equal(canProject(limited, "one", "read"), true);
  assert.equal(canProject(limited, "one", "configure"), false);
  assert.equal(canProject(limited, "two", "configure"), true);
  assert.equal(canProject(limited, "three", "read"), false);
  assert.equal(canOrganization(limited, "members"), false);
  assert.equal(canProject({ role: "Viewer", systemGrants: { two: "Admin" } }, "two", "configure"), false);
  assert.equal(canProject({ role: "Owner", systemGrants: {} }, "one", "read"), false);
  assert.deepEqual(parseSystemGrants({ one: "invalid" }), {});
  assert.deepEqual(parseSystemGrants(null), {});
  assert.equal(canProject({ role: "Owner" }, "one", "read"), true);
});
