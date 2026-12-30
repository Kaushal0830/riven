// Benchmark Express TypeScript API with SQLi, command injection, and mass assignment.
import express from "express";
import { execSync } from "child_process";

const app = express();
const db: any = { query: (_sql: string) => [] };

app.get("/api/orders", (req: any, res: any) => {
  const orderId = req.query.id;
  const rows = db.query(`SELECT * FROM orders WHERE id = ${orderId}`);
  res.json(rows);
});

app.post("/api/diagnostics", (req: any, res: any) => {
  const host = req.body.host;
  const output = execSync(`nslookup ${host}`);
  res.send(output.toString());
});

app.put("/api/accounts/settings", (req: any, res: any) => {
  const account: Record<string, unknown> = { role: "member" };
  Object.assign(account, req.body);
  res.json(account);
});

export default app;
