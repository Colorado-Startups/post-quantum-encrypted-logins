export default {
  async fetch(): Promise<Response> {
    return new Response("ok", {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  },
};
