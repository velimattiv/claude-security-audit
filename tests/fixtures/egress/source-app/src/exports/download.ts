// FIXTURE (vulnerable by design). Two ways to the finished file, neither with the PIN.
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { jobs } from "../jobs";

export async function downloadExport(req, res) {
  const job = await jobs.find(req.params.jobNo);
  if (job.state !== "finished") {
    return res.status(409).end();
  }
  res.download(job.archivePath);
}

// A day-long link to the same file. It works outside every later check.
export async function storageLink(req, res) {
  const job = await jobs.find(req.params.jobNo);
  const link = await getSignedUrl(bucket, objectOf(job), { expiresIn: 86400 });
  res.redirect(303, link);
}
