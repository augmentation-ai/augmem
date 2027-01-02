module post_write_bench
import std.http

fn c(a: Str, b: Str) -> Str effect[Pure]
  return str_concat(a, b)
end

fn tok(i: Int) -> Str effect[Pure]
  return c("0000000000000000000000000000000", format_int(i))
end

fn rpc(port: Int, tidx: Int, body: Str) -> Str effect[Io]
  let hdr = c("Authorization: Bearer ", c(tok(tidx), "\r\nContent-Type: application/json\r\n"))
  let fd = http_client("localhost", port, 5000, "POST", "/mcp", hdr, body)
  assert fd >= 0
  let h = http_head(fd, false, 5000)
  assert str_starts_with(h, "HTTP/1.1 200")
  let a = http_text(fd, http_frame(h, false), 5000, "BAD")
  let _ = net_close(fd)
  assert !str_eq(a, "BAD") && str_contains(a, "\"isError\":false")
  return a
end

fn recall_ms(port: Int, tidx: Int, q: Str) -> Int effect[Io]
  let body = c("{\"id\":\"pw\",\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"memory_recall\",\"arguments\":{\"query\":", c(json_quote(q), ",\"k\":1}}}"))
  let t0 = clock_monotonic_ns()
  let a = rpc(port, tidx, body)
  let dt = (clock_monotonic_ns() - t0) / 1000
  assert str_contains(a, q)
  return dt
end

fn save_ms(port: Int, tidx: Int, content: Str) -> Int effect[Io]
  let body = c("{\"id\":\"pw\",\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"memory_save\",\"arguments\":{\"content\":", c(json_quote(content), "}}}"))
  let t0 = clock_monotonic_ns()
  let _ = rpc(port, tidx, body)
  return (clock_monotonic_ns() - t0) / 1000
end

fn main() -> Int effect[Io]
  assert cli_argc() == 2
  let port = h_number(cli_arg(1), 10)
  assert port > 0
  # Warm cache on archive1001
  let _ = recall_ms(port, 1, "archive1001")
  let pre_hit = recall_ms(port, 1, "archive1001")
  let wr_us = save_ms(port, 1, "postwrite_probe_token_994411 sapphire update")
  # First recall after write re-warms cache on new head (parent already refreshed!)
  let post_miss = recall_ms(port, 1, "postwrite_probe_token_994411")
  let post_hit1 = recall_ms(port, 1, "postwrite_probe_token_994411")
  let post_hit2 = recall_ms(port, 1, "postwrite_probe_token_994411")
  print_line(c("PRE_WRITE_HIT_US=", format_int(pre_hit)))
  print_line(c("WRITE_US=", format_int(wr_us)))
  print_line(c("POST_WRITE_FIRST_US=", format_int(post_miss)))
  print_line(c("POST_WRITE_HIT1_US=", format_int(post_hit1)))
  print_line(c("POST_WRITE_HIT2_US=", format_int(post_hit2)))
  assert post_hit1 <= 15000 && post_hit2 <= 15000
  print_line("POST_WRITE_HIT_LE_15MS_PASS")
  return exit_code(0)
end
