module verify_assets
fn verify(name:Str,digest:Str) -> Int effect[Io]
  let path=str_concat(cli_arg(1),str_concat("/",name))
  let metadata=fs_lstat(path)
  if metadata[3]!=1 || metadata[2]<1 || metadata[2]>500000
    return 65
  end
  if !str_eq(sha256_bytes(fs_read_bytes(path)),digest)
    return 65
  end
  print_line(str_concat("verified ",name))
  return 0
end
fn main() -> Int effect[Io]
  if cli_argc()!=2 || !str_eq(env_get("AUG_READONLY_GATE"),"1")
    return exit_code(64)
  end
  if verify("augctl-aug","a87217ca29ae8679dd7d1e49de9c8cf06f664fc7c1f62270893ff0f66658d3b8")!=0
    return exit_code(65)
  end
  if verify("augmem-import","a87217ca29ae8679dd7d1e49de9c8cf06f664fc7c1f62270893ff0f66658d3b8")!=0
    return exit_code(65)
  end
  if verify("augmemd","a87217ca29ae8679dd7d1e49de9c8cf06f664fc7c1f62270893ff0f66658d3b8")!=0
    return exit_code(65)
  end
  return exit_code(0)
end
