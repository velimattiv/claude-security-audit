// FIXTURE (vulnerable by design). The only place that issues export_pin.
import { signPin, pinMatches } from "../pins";

export async function unlockExport(req, res) {
  const { jobNo } = req.params;
  if (!(await pinMatches(jobNo, req.body.pin))) {
    return res.status(403).end();
  }
  res.cookie("export_pin", signPin(jobNo), { httpOnly: true, maxAge: 600_000 });
  res.status(204).end();
}
