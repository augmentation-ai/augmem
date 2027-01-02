fn witness() -> Int effect[Io]
  if !seed_denied("seed","") || !seed_denied("seed","0") || seed_denied("seed","1") || seed_denied("audit","")
    return exit_code(41)
  end
  let token = "00000000000000000000000000000001"
  let row = cat(sha(token),"|alpha|red|local")
  let rows = cat(row,"\n")
  let auth = cat("Authorization: Bearer ",cat(token,"\r\n"))
  let h = cat("POST /mcp HTTP/1.1\r\nHost: localhost\r\n",auth)
  if !registry_ok(rows) || registry_ok(cat(rows,rows)) || !str_eq(authenticate(rows,cat(h,"\r\n")),row) || str_len(authenticate(rows,cat(h,cat(auth,"\r\n")))) != 0
    return exit_code(41)
  end
  if bearer_ct_eq("abcdef","abcdee") || !bearer_ct_eq("a","a")
    return exit_code(41)
  end
  if !unsafe_value("GITHUB_PAT_") || !unsafe_value("SK-ANT-") || !unsafe_value("PRIVATE KEY") || !unsafe_value("ghp_") || !unsafe_value("Bearer ")
    return exit_code(41)
  end
  if allowed("bench") || !allowed("save") || !allowed("open") || !allowed("restore") || !allowed("forget") || !allowed("recall")
    return exit_code(41)
  end
  if !params_ok(row,"save","{\"content\":\"hello\",\"project_id\":\"red\"}") || params_ok(row,"save","{\"project_id\":\"blue\",\"content\":\"hello\"}") || params_ok(row,"save","{\"content\":\"   \"}")
    return exit_code(41)
  end
  if params_ok(row,"recall","{\"query\":\"z\",\"k\":201}") || params_ok(row,"recall","{\"query\":\"z\",\"k\":0}") || recall_limit("{}") != 50
    return exit_code(41)
  end
  if valid_obj("{\"q\":1,\"q\":0}") || valid_obj("{\"x\":0,}") || valid_obj("{}a") || !valid_obj(catalog())
    return exit_code(41)
  end
  let a = dispatch(0,row,"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}")
  if !str_eq(a,"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}") || !str_contains(dispatch(0,row,"{"),"-32700") || !str_contains(dispatch(0,row,"[]"),"-32600") || !str_contains(dispatch(0,row,"{\"jsonrpc\":\"2.0\",\"method\":\"none\",\"id\":2}"),"-32601")
    return exit_code(41)
  end
  let df: List[Int] = [1,1,1]
  if bm25(" red "," red ",df) != 2876 || str_eq(image("a","",replay("")),image("b","",replay("")))
    return exit_code(41)
  end
  if day_start("1970-01-01") != 0 || day_start("2023-12-01") < 1 || day_start("2024-02-29") != 1709164800 || day_start("2100-02-29") != -1 || day_start("2024-13-01") != -1
    return exit_code(41)
  end
  if params_ok(row,"update_summary","{}") || !params_ok(row,"upkeep_done","{}") || params_ok(row,"recall","{\"query\":\"a\",\"careful\":123}")
    return exit_code(41)
  end
  if !unsafe_value("PASSWORD=demo") || !unsafe_value("API_KEY") || !unsafe_value("token=abc") || registry_ok(cat(sha(token),"|alpha|red|remote\n"))
    return exit_code(41)
  end
  if str_eq(cursor_for("alpha","abc",512),cursor_for("beta","abc",512)) || edge("z☃",2) != 1
    return exit_code(41)
  end
  let src = "{\"id\":\"x\",\"tenant\":\"alpha\",\"project_id\":\"red\",\"namespace\":\"demo\",\"ts\":2,\"type\":\"fact\",\"content\":\"z\"}"
  let imported = import_row(row,src)
  if !str_eq(decode_note(field(imported,7)),src) || str_len(import_row("a|alpha|blue|local",src)) != 0
    return exit_code(41)
  end
  if !validblock(34816) || validblock(113) || validblock(0) || validblock(35088) || !capacity(2000000) || capacity(2000001)
    return exit_code(41)
  end
  if str_eq(cachekey("a","r","q"),cachekey("a","s","q")) || str_eq(cachekey("a","r","q"),cachekey("b","r","q"))
    return exit_code(41)
  end
  let c=context()
  let h=blank()
  let path="trial"
  if !commit(c,path,"a",h)
    return exit_code(41)
  end
  let _=wr(c+8,1)
  if !commit(c,path,"a",h) || rd(c+8)!=0
    return exit_code(41)
  end
  let _=wr(c+128,0)
  assert fs_write_atomic("orphan.s0",b"torn")
  if !str_eq(verifyhead(c,"orphan","a",sealhead("a",h)),h) || str_len(verifyhead(c,path,"a",sealhead("b",h)))!=0
    return exit_code(41)
  end
  let _=packrow(c,rd(c),imported,0,0)
  let state=pair("1",pair(genesis(),pair(genesis(),"2")))
  let next=appendblock(c,path,h,state,cat(imported,"\n"),false)
  let pin=sealhead("a",next)
  if !str_eq(verifyhead(c,path,"a",pin),next)
    return exit_code(41)
  end
  let _=wr(c+128,0)
  assert fs_write_atomic("trial.s0",b"changed")
  if str_len(verifyhead(c,path,"a",pin))!=0
    return exit_code(41)
  end
  assert fs_write_atomic("trial.s0",utf8_bytes(cat(imported,"\n")))
  let _=wr(rd(c),9)
  assert fs_write_atomic("trial.s0.idx",readspan(rd(c),272))
  if str_len(verifyhead(c,path,"a",pin))!=0
    return exit_code(41)
  end
  let table=mem(33554432)
  let _=seen(table,1,1)
  let _=seen(table,1,2)
  if seen(table,1,0)!=1
    return exit_code(41)
  end
  if !str_eq(bind_host(""),"localhost") || !str_eq(bind_host("localhost"),"localhost") || !str_eq(bind_host("external.example"),"")
    return exit_code(41)
  end
  if bind_host_allowed("external.example") || !bind_host_allowed("") || !bind_host_allowed("localhost")
    return exit_code(41)
  end
  if scope_gen_offset(0)!=8 || scope_gen_offset(2)!=24
    return exit_code(41)
  end
  let _=shared_cache_put(c,"keyA","payloadA")
  if !str_eq(shared_cache_get(c,"keyA"),"payloadA") || str_len(shared_cache_get(c,"keyB"))!=0
    return exit_code(41)
  end
  # Held per-slot lock must cause shared_cache_put to refuse (return 0) without overwriting.
  let csh=rd(c+344)
  let csl=cache_slot("keyA")
  let cbase=csh+4096+csl*66000
  let _=c_atomic_exchange(cbase+65992,1,3)
  if shared_cache_put(c,"keyA","OVERWRITE")!=0 || !str_eq(shared_cache_get(c,"keyA"),"payloadA")
    return exit_code(41)
  end
  let _=c_atomic_exchange(cbase+65992,0,3)
  # Corrupted length larger than payload must cause shared_cache_get to reject.
  let _=c_atomic_exchange(cbase+8,200,3)
  if str_len(shared_cache_get(c,"keyA"))!=0
    return exit_code(41)
  end
  # Upper-bound pruning and exact-bonus-only memmem prefilter checks.
  if can_enter_topk(64,64,0,1001250) || !can_enter_topk(64,64,1,1001250) || !can_enter_topk(10,64,0,9999999)
    return exit_code(41)
  end
  if !needs_exact_bonus(64,64,0,1250) || needs_exact_bonus(64,64,1,1250) || needs_exact_bonus(10,64,0,9999999)
    return exit_code(41)
  end
  # Direct raw-mmap memmem prefilter verification against trial.s0.
  let msc=c+352
  let _=wr(msc,-1)
  let _=wr(msc+8,0)
  let _=wr(msc+16,0)
  let _=wr(rd(c),0)
  let _=wr(rd(c)+8,0)
  let _=wr(rd(c)+16,fs_lstat("trial.s0")[2])
  let _=wr(rd(c)+40,100)
  if !seg_has_query("trial",rd(c),"demo",100,msc) || seg_has_query("trial",rd(c),"NOT_PRESENT_ZZZ",100,msc) || seg_has_query("trial",rd(c),"demo",101,msc)
    return exit_code(41)
  end
  if rd(msc+16)>0
    let _=release(rd(msc+8),rd(msc+16))
    let _=wr(msc+16,0)
  end
  if max_workers()!=16 || !is_readonly_op("recall") || !is_readonly_op("open") || is_readonly_op("save")
    return exit_code(41)
  end
  if refine_shortlist_cap(1)!=64 || refine_shortlist_cap(50)!=200 || refine_shortlist_cap(200)!=256
    return exit_code(41)
  end
  if cache_slot("a")!=1 || cache_slot("")!=0
    return exit_code(41)
  end
  let st_touched=mem(4096)
  let st_cnt=mem(64)
  let _=wr(st_cnt,0)
  let _=seen_tracked(table,st_touched,st_cnt,5,1)
  let _=seen_tracked(table,st_touched,st_cnt,5,2)
  if seen_tracked(table,st_touched,st_cnt,5,0)!=1 || rd(st_cnt)!=1
    return exit_code(41)
  end
    assert !can_enter_topk(50,50,100,1001350)
  if can_skip_no_vec(49,50,1,2,999999) || can_skip_no_vec(50,50,2,2,999999) || can_skip_no_vec(50,50,1,2,5759) || !can_skip_no_vec(50,50,1,2,5760)
    return exit_code(41)
  end
  if can_skip_no_vec_exact(63,64,true,1,999999) || can_skip_no_vec_exact(64,64,false,1,999999) || can_skip_no_vec_exact(64,64,true,0,999999) || can_skip_no_vec_exact(64,64,true,1,7009) || !can_skip_no_vec_exact(64,64,true,1,7010)
    return exit_code(41)
  end
  if can_skip_no_bonus_exact(63,64,true,1,0,999999) || can_skip_no_bonus_exact(64,64,false,1,0,999999) || can_skip_no_bonus_exact(64,64,true,0,0,999999) || can_skip_no_bonus_exact(64,64,true,1,0,1249) || !can_skip_no_bonus_exact(64,64,true,1,0,1250)
    return exit_code(41)
  end
  if can_zero_bonus_exact(false,1,false,"",1,2) || can_zero_bonus_exact(true,0,false,"",1,2) || can_zero_bonus_exact(true,1,true,"",1,2) || can_zero_bonus_exact(true,1,false,"ns",1,2) || can_zero_bonus_exact(true,1,false,"",2,2) || !can_zero_bonus_exact(true,1,false,"",1,2)
    return exit_code(41)
  end
  return exit_code(0)
end

