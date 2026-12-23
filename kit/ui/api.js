async function ask(path, options) {
  let reply;
  try {
    reply = await fetch(path, { credentials: "same-origin", ...options });
  } catch {
    throw new Error("The recon-recursion server isn't running");
  }
  const body = await reply.json().catch(() => ({}));
  if (!reply.ok) throw new Error(body.error || `Something went wrong (${reply.status})`);
  return body;
}
// The link from the terminal ends up at /#key=... Changes need this key. It is kept per port, unlike the
// cookie, which the browser also sends to other programs on this computer.
if (location.hash.startsWith("#key=")) {
  localStorage.setItem("key", location.hash.slice(5));
  history.replaceState(null, "", "/");
}
// A long answer, line by line.
export async function* openStream(path, body, signal) {
  const reply = await fetch(path, { ...asPost(body), credentials: "same-origin", signal });
  if (!reply.ok) throw new Error((await reply.json().catch(() => ({}))).error || `Something went wrong (${reply.status})`);
  const reader = reply.body.pipeThrough(new TextDecoderStream()).getReader();
  for (let rest = ""; ;) {
    const { done, value } = await reader.read();
    if (done) return;
    const lines = (rest + value).split("\n");
    rest = lines.pop();
    for (const line of lines) yield JSON.parse(line);
  }
}
const asPost = (body) => ({ method: "POST", headers: { "Content-Type": "application/json", "X-Recon": localStorage.getItem("key") || "" }, body: JSON.stringify(body || {}) });
export const get = (path) => ask(path);
export const post = (path, body) => ask(path, asPost(body));
