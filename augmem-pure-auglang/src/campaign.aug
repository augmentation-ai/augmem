module campaign

fn run(exe: Str,args: Str) -> Int effect[Io]
  let r = proc_run_argv(exe,args,".",20000)
  assert !json_get_bool(r,"timed_out",true)
  if !str_eq(json_get_str(r,"stderr"),"")
    print_line(json_get_str(r,"stderr"))
    return exit_code(72)
  end
  return json_get_int(r,"rc",-999)
end
fn trial(file: Str,old: Str,newtext: Str,want: Int) -> Int effect[Io]
  let original = str_from_bytes(fs_read_bytes(str_concat("clean/",file)))
  let mut i = 0
  let mut hit = -1
  while i+str_len(old) <= str_len(original)
    if str_byte(original,i) == str_byte(old,0) && str_eq(str_slice(original,i,i+str_len(old)),old)
      assert hit < 0
      hit = i
    end
    i = i+1
  end
  assert hit >= 0
  let changed = str_concat(str_slice(original,0,hit),str_concat(newtext,str_slice(original,hit+str_len(old),str_len(original))))
  assert !str_eq(changed,original)
  assert fs_write_atomic(file,utf8_bytes(changed))
  let status = compile()
  assert fs_write_atomic(file,utf8_bytes(original))
  assert status == 0
  let code = run("./mutant","")
  print_line(str_concat(old,str_concat(" -> ",str_concat(newtext,str_concat(" rc=",format_int(code))))))
  assert code == want
  return 1
end
fn compile() -> Int effect[Io]
  let t=env_get("TMPDIR")
  return run(cli_arg(1),str_concat("build\nchecks.aug\n--fn\nwitness\n--opt\n0\n--cc\n",str_concat(t,str_concat("/driver\n-o\n",str_concat(t,"/mutant")))))
end
fn killcase(a: Str,b: Str) -> Int effect[Io]
  return trial("checks.aug",a,b,41)
end
fn main() -> Int effect[Io]
  assert compile() == 0 && run("./mutant","") == 0
  print_line("unchanged control rc=0")
  let _ = killcase("hits != 1","hits != 2")
  let _ = killcase("diff == 0","diff >= 0")
  let _ = killcase("github_pat_","gitfake_")
  let _ = killcase("sk-","sk-none-")
  let _ = killcase("private key","private no")
  let _ = killcase("ci(s,\"ghp_\")","ci(s,\"ghq_\")")
  let _ = killcase("ci(s,\"bearer \")","ci(s,\"bear \")")
  let _ = killcase("!str_eq(word,field(row,2))","false")
  let _ = killcase("nat(val) > 200","nat(val) > 201")
  let _ = killcase("nat(val) < 1 || (str_eq","nat(val) < 0 || (str_eq")
  let _ = killcase("json_get_int(p, \"k\", 50)","json_get_int(p, \"k\", 5)")
  let _ = killcase("if str_contains(seen, mk)","if false")
  let _ = killcase("nxt >= stop || d[nxt] == 125","nxt >= stop")
  let _ = killcase("j_skip_ws(d,e,n) == n","j_skip_ws(d,e,n) <= n")
  let _ = killcase("err(\"null\",-32700","err(\"null\",-32701")
  let _ = killcase("-32600,\"Invalid request\")\n    end","-32601,\"Invalid request\")\n    end")
  let _ = killcase("-32601,\"Method","-32602,\"Method")
  let _ = killcase("str_eq(method,\"ping\")","str_eq(method,\"pong\")")
  let _ = killcase("tf * 2.2","tf * 2.0")
  let _ = killcase("sha(pair(sc,h)),cat(\"\\n\",body)","sha(h),cat(\"\\n\",body)")
  let _ = killcase("str_len(h_trim(word)) == 0","str_len(h_trim(word)) < 0")
  let _ = killcase("str_len(h) != 64 || marked(seen,h)","str_len(h) != 63 || marked(seen,h)")
  let _ = killcase("y/400 - 477","y/400 - 478")
  let _ = killcase("year%100 != 0","year%100 == 0")
  let _ = killcase("month > 12","month > 11")
  let _ = killcase("str_len(text(p,\"summary\")) > 0","str_len(text(p,\"summary\")) >= 0")
  let _ = killcase("str_eq(m,\"upkeep_done\") || str_len","false || str_len")
  let _ = killcase("!str_eq(val,\"false\")","false")
  let _ = killcase("ci(s,\"password=\")","ci(s,\"xpassword=\")")
  let _ = killcase("ci(s,\"api_key\")","ci(s,\"api_xyz\")")
  let _ = killcase("ci(s,\"token=\")","ci(s,\"toke=\")")
  let _ = killcase("!str_eq(url,\"local\")","false")
  let _ = killcase("pair(sc,pair(r,num(pos)))","pair(r,num(pos))")
  let _ = killcase(" & 192) == 128"," & 192) == 192")
  let _ = killcase("!str_eq(text(s,\"project_id\"),field(scrow,2))","false")
  let _ = killcase("encode_note(content),encode_note(s)","encode_note(content),encode_note(content)")
  let _ = killcase("n<=272*128","n<272*128")
  let _ = killcase("n%272==0","n%272==1")
  let _ = killcase("n<=2000000","n<2000000")
  let _ = killcase("pair(sc,pair(h,p))","pair(sc,pair(sc,p))")
  let _ = killcase("pair(sc,pair(h,p))","pair(h,p)")
  let _ = killcase("wr(c+8,0)\n  let _=savebuf","wr(c+8,1)\n  let _=savebuf")
  let _ = killcase("if !str_eq(root,field(h,2))","if regular(partname(path,total)) && !regular(cat(partname(path,total),\".idx\")) || !str_eq(root,field(h,2))")
  let _ = killcase("!str_eq(data,sealhead(sc,h))","false")
  let _ = killcase("pair(sha256_file(file),sha256_file","pair(genesis(),sha256_file")
  let _ = killcase("sha256_file(cat(file,\".idx\"))","genesis()")
  let _ = killcase("if rd(table+8*j)==0 && flag>0\n    let _=wr(table+8*j,key*4+flag)\n    return 0","if flag>0\n    let _=wr(table+8*j,key*4+flag)\n    return 0")
  let _ = killcase("!str_eq(flag,\"1\")","false")
  let _ = killcase("return \"localhost\"","return \"\"")
  let _ = killcase("str_len(raw) == 0 || str_eq(raw, \"localhost\")","true")
  let _ = killcase("return 8 + si * 8","return 8")
  let _ = killcase("if c_atomic_exchange(lock_ptr, 1, 2)!=0\n    return 0\n  end","let _=0")
  let _ = killcase("if s1!=s2 || str_len(out)!=ln","if s1!=s2 && str_len(out)!=ln")
  let _ = killcase("return 16","return 1")
  let _ = killcase("str_eq(m, \"recall\") || str_eq(m, \"open\")","str_eq(m, \"recall\")")
  let _ = killcase("if cap > 256\n    cap = 256","if cap > 255\n    cap = 255")
  let _ = killcase("return b[0]%8","return 0")
  let _ = killcase("let _=wr(tcnt_ptr,tc+1)","let _=wr(tcnt_ptr,tc)")
  let _ = killcase("return size0<k || score0+1001250>floor","return size0<k || score0+1001250>=floor")
  let _ = killcase("return size0>=k && score0+1250<=floor","return size0>=k && score0+1250<floor")
  let _ = killcase("if qlen<=1 || rd(d+40)<since","if qlen<=1 || rd(d+40)<=since")
  let _ = killcase("return c_memmem(a+rd(d+8),rd(d+16),query,qlen)!=0","return true")
  let _ = killcase("return size0>=k && hd!=full && floor>=5760","return size0>=k && hd!=full && floor>=5759")
  let _ = killcase("return size0>=k && hd!=full && floor>=5760","return size0>=k && floor>=5760")
  let _ = killcase("return size0>=k && q_words_ok && q_cnt>0 && floor>=7010","return size0>=k && q_words_ok && q_cnt>0 && floor>=7009")
  let _ = killcase("return size0>=k && q_words_ok && q_cnt>0 && floor>=7010","return size0>=k && q_cnt>0 && floor>=7010")
  let _ = killcase("return size0>=k && q_words_ok && q_cnt>0 && score0+1250<=floor","return size0>=k && q_words_ok && q_cnt>0 && score0+1250<floor")
  let _ = killcase("return size0>=k && q_words_ok && q_cnt>0 && score0+1250<=floor","return size0>=k && q_cnt>0 && score0+1250<=floor")
  let _ = killcase("return q_words_ok && q_cnt>0 && !vec_all && str_len(space)==0 && ns_fp!=upkeep_fp","return q_words_ok && q_cnt>0 && str_len(space)==0 && ns_fp!=upkeep_fp")
  let _ = killcase("return q_words_ok && q_cnt>0 && !vec_all && str_len(space)==0 && ns_fp!=upkeep_fp","return q_words_ok && q_cnt>0 && !vec_all && ns_fp!=upkeep_fp")
  let _ = killcase("return q_words_ok && q_cnt>0 && !vec_all && str_len(space)==0 && ns_fp!=upkeep_fp","return q_words_ok && q_cnt>0 && !vec_all && str_len(space)==0")
  print_line("71/71 passed")
  return exit_code(0)
end

