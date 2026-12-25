// FIXTURE (vulnerable by design). Live progress that also sends the finished lines.
export async function exportProgress(req, res) {
  res.set("Content-Type", "text/event-stream");
  for await (const part of followJob(req.params.jobNo)) {
    res.write(`data: ${JSON.stringify(part)}\n\n`);
  }
}
