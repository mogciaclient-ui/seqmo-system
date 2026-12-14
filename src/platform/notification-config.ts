import { z } from "zod";
export const notificationConfigSchema = z
  .object({
    routes: z
      .array(
        z.object({
          audience: z.enum(["customer", "operator", "maintainer"]),
          email: z.email().max(254),
          minSeverity: z.enum(["info", "low", "medium", "high", "critical"]),
        }),
      )
      .max(10),
    monthlyReports: z.boolean(),
    maintainerApprovedByCustomer: z.boolean().default(false),
  })
  .refine(
    (value) =>
      !value.routes.some((route) => route.audience === "maintainer") ||
      value.maintainerApprovedByCustomer,
    "maintainer_customer_approval_required",
  );
