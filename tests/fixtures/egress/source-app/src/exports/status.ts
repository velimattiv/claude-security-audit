// FIXTURE. The only reader of export_pin. The check is right, but it guards the
// progress page and not the file.
import { pinIsValid } from "../pins";
import { jobs } from "../jobs";

export async function exportStatus(req, res) {
  const job = await jobs.find(req.params.jobNo);
  if (!pinIsValid(req.cookies.export_pin, job.no)) {
    return res.status(403).end();
  }
  res.json({ no: job.no, state: job.state, pages: job.pages });
}
