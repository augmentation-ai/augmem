module tamper
extern fn view_slice(data: Bytes, start: Int, n: Int) -> Bytes effect[Pure] safety[Safe]
fn oct(n: Int) -> Bytes effect[Pure]
  return bytes_concat(hex"", view_slice(hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", n & 255, 1))
end
fn take(a: Bytes, i: Int, n: Int) -> Bytes effect[Pure]
  if i < 0 || n < 0 || i > len(a) || n > len(a) - i
    return hex""
  end
  return bytes_concat(hex"", view_slice(a, i, n))
end
fn flip(b: Bytes,n: Int) -> Bytes effect[Pure]
  assert n < len(b)
  return bytes_concat(take(b,0,n),bytes_concat(oct(b[n]^1),take(b,n+1,len(b)-n-1)))
end
fn run(exe: Str,arg: Str) -> Int effect[Io]
  let r = proc_run_argv(exe,arg,".",10000)
  assert !json_get_bool(r,"timed_out",true)
  return json_get_int(r,"rc",-1)
end
fn main() -> Int effect[Io]
  assert str_eq(env_get("AUG_READONLY_GATE"),"1")
  assert str_ends_with_ci(fs_realpath("."),"/negative")
  let w=str_concat("mcp-fixture/",str_concat(sha256_bytes(utf8_bytes("alpha|red")),".wal"))
  let suffix=["",".s0",".s0.idx"]
  let mut i=0
  while i<3
    let file=str_concat(w,suffix[i])
    let clean=fs_read_bytes(file)
    assert run("../augctl-aug","audit")==0
    assert fs_write_atomic(file,flip(clean,len(clean)/2))
    assert run("../augctl-aug","audit")==65
    assert fs_write_atomic(file,clean)
    print_line(str_concat("bit refusal 65 header",suffix[i]))
    i=i+1
  end
  assert run("../augctl-aug","audit")==0
  return exit_code(0)
end
