module fixture
import std.http
fn c(a: Str,b: Str) -> Str effect[Pure]
  return str_concat(a,b)
end
fn tok(i: Int) -> Str effect[Pure]
  return c("0000000000000000000000000000000",format_int(i))
end
fn auth(i: Int) -> Str effect[Pure]
  if i == 0
    return ""
  end
  let a = c("Authorization: Bearer ",c(tok(i),"\r\n"))
  if i == 9
    return c(a,c("authorization: Bearer ",c(tok(1),"\r\n")))
  end
  return a
end
fn readport(path: Str) -> Int effect[Io]
  let start = clock_monotonic_ns()
  while clock_monotonic_ns()-start < 5000000000
    if fs_exists(path)
      let s = str_from_bytes(fs_read_bytes(path))
      if str_len(s) >= 5
        return h_number(str_slice(s,0,str_len(s)-1),10)
      end
    end
  end
  return -1
end
fn wire(port: Int,i: Int,body: Str,code: Int,sse: Bool) -> Str effect[Io]
  let mut hdr = c(auth(i),"Content-Type: application/json\r\n")
  let mut method = "POST"
  let mut path = "/mcp"
  if str_len(body) == 0
    method = "GET"
    path = "/healthz"
  end
  if sse
    hdr = c(hdr,"Accept: text/event-stream\r\n")
  end
  let fd = http_client("localhost",port,6000,method,path,hdr,body)
  assert fd >= 0
  let h = http_head(fd,false,6000)
  assert str_starts_with(h,c("HTTP/1.1 ",format_int(code)))
  let a = http_text(fd,http_frame(h,false),6000,"BAD")
  let _ = net_close(fd)
  assert !str_eq(a,"BAD") && !str_contains(a,tok(1))
  if sse
    assert str_eq(http_header(h,"content-type"),"text/event-stream") && str_starts_with(a,"data: ") && str_ends_with_ci(a,"\n\n")
    return str_slice(a,6,str_len(a)-2)
  end
  return a
end
fn envelope(m: Str,p: Str) -> Str effect[Pure]
  return c("{\"id\":\"a7\",\"jsonrpc\":\"2.0\",\"method\":",c(json_quote(m),c(",\"params\":",c(p,"}"))))
end
fn call(port: Int,i: Int,m: Str,args: Str,bad: Bool,sse: Bool) -> Str effect[Io]
  let p = c("{\"name\":\"memory_",c(m,c("\",\"arguments\":",c(args,"}"))))
  let a = wire(port,i,envelope("tools/call",p),200,sse)
  assert str_starts_with(a,"{\"jsonrpc\":\"2.0\",\"id\":\"a7\",\"result\":{\"content\":[{\"type\":\"text\",\"text\":")
  if bad
    assert str_contains(a,"\"isError\":true") && !str_contains(a,"orchid")
  else
    assert str_contains(a,"\"isError\":false")
  end
  return a
end
fn save(port: Int,i: Int,value: Str,bad: Bool) -> Str effect[Io]
  return call(port,i,"save",c("{\"content\":",c(json_quote(value),"}")),bad,false)
end
fn check(port: Int) -> Int effect[Io]
  let ping = envelope("ping","{}")
  assert str_eq(wire(port,1,"",200,false),"{\"ok\":true}")
  assert str_eq(wire(port,0,ping,401,false),"{}")
  assert str_eq(wire(port,5,ping,401,false),"{}")
  assert str_eq(wire(port,9,ping,401,false),"{}")
  print_line("health and auth PASS")
  assert str_contains(wire(port,1,envelope("initialize","{\"protocolVersion\":\"2025-03-26\"}"),200,false),"2025-03-26")
  assert str_contains(wire(port,1,envelope("initialize","{}"),200,true),"2025-06-18")
  assert str_len(wire(port,1,"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",202,false)) == 0
  let list = wire(port,1,envelope("tools/list","{}"),200,false)
  assert str_len(list) <= 24576 && str_contains(list,"memory_save") && str_contains(list,"memory_recall") && str_contains(list,"memory_open") && str_contains(list,"memory_forget") && str_contains(list,"memory_restore")
  print_line(c("tools/list bytes=",format_int(str_len(list))))
  assert str_contains(list,"memory_upkeep_done") && str_contains(list,"memory_update_summary") && str_contains(list,"careful") && str_contains(list,"cursor")
  assert str_eq(list,wire(port,1,envelope("tools/list","{}"),200,true))
  assert fs_write_atomic("list.json",utf8_bytes(list))
  assert str_contains(wire(port,1,"{",200,false),"-32700")
  assert str_contains(wire(port,1,"[]",200,false),"-32600")
  assert str_contains(wire(port,1,envelope("bad","{}"),200,false),"-32601")
  assert str_contains(wire(port,1,envelope("tools/call","{}"),200,false),"-32602")
  assert str_contains(wire(port,1,"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":42}",200,true),"\"id\":42")
  print_line("RPC and SSE PASS")
  let _ = save(port,1,"github_pat_",true)
  let _ = save(port,1,"sk-ant-",true)
  let _ = save(port,1,c("-----BEGIN RSA ","PRIVATE KEY-----"),true)
  let _ = call(port,1,"save","{\"content\":\"github\\u005fpat_\"}",true,false)
  let _ = call(port,1,"save","{\"project_id\":\"blue\",\"content\":\"wrong\"}",true,false)
  let _ = call(port,1,"save","{\"tenant\":\"beta\",\"content\":\"wrong\"}",true,false)
  let _ = call(port,1,"recall","{\"query\":\"missing\",\"k\":201}",true,false)
  print_line("save refusal and scope PASS")
  let id = "{\"id\":\"1\"}"
  assert str_contains(call(port,1,"save","{\"content\":\"Live now: hue = orchid amber\"}",false,false),"SAVED id=1 ")
  assert str_contains(call(port,1,"recall","{\"query\":\"orchid\"}",false,true),"recall_k\\\":50")
  assert str_contains(call(port,1,"open",id,false,false),"amber")
  let _ = call(port,2,"open",id,true,false)
  let _ = call(port,3,"open",id,true,false)
  let _ = call(port,1,"forget",id,false,false)
  let _ = call(port,1,"open",id,true,false)
  let _ = call(port,1,"restore",id,false,false)
  assert str_contains(call(port,1,"open",id,false,true),"amber")
  print_line("save recall open hide restore PASS")
  let cut = unix_seconds()
  while unix_seconds() == cut
    let _ = clock_monotonic_ns()
  end
  let _ = call(port,1,"save","{\"content\":\"Correction: hue = orchid violet\"}",false,false)
  let latest = call(port,1,"recall","{\"query\":\"orchid\"}",false,false)
  assert str_contains(latest,"violet") && !str_contains(latest,"amber")
  let old = call(port,1,"recall",c("{\"query\":\"orchid\",\"as_of\":",c(format_int(cut),"}")),false,false)
  assert str_contains(old,"amber") && !str_contains(old,"violet")
  assert str_contains(call(port,1,"recall","{\"query\":\"xyzzyzz\"}",false,false),"ABSTAIN")
  print_line("newest and as-of and abstain PASS")
  let _ = call(port,1,"save","{\"content\":\"line\\nbar|snow\\u2603\"}",false,false)
  let unicode = call(port,1,"open","{\"id\":5}",false,true)
  assert str_contains(unicode,"bar|snow") && str_contains(unicode,"line")
  print_line("multiline and escaped content PASS")
  return 0
end
fn row(i: Int,path: Str) -> Str effect[Pure]
  return c(sha256_bytes(utf8_bytes(tok(i))),c("|",c(path,"\n")))
end
fn prepare() -> Int effect[Io]
  let a = c(row(1,"alpha|red|local"),row(2,"alpha|blue|local"))
  let all = c(a,row(3,"beta|red|local"))
  assert !fs_exists("mcp-fixture/scopes")
  assert fs_write_atomic("mcp-fixture/scopes",utf8_bytes(all))
  return 0
end
fn inner(a: Str) -> Str effect[Pure]
  let prefix = "{\"jsonrpc\":\"2.0\",\"id\":\"a7\",\"result\":{\"content\":["
  let suffix = "],\"isError\":false}}"
  return json_get_str(str_slice(a,str_len(prefix),str_len(a)-str_len(suffix)),"text")
end
fn extended(port: Int) -> Int effect[Io]
  let id = "{\"id\":\"1\"}"
  let _ = call(port,1,"forget","{\"id\":\"1\",\"reason\":\"test\"}",false,true)
  let _ = call(port,1,"open",id,true,true)
  let _ = call(port,1,"restore",id,false,true)
  let _ = call(port,1,"update_summary","{\"summary\":\"birch\\nold\"}",false,true)
  let _ = call(port,1,"update_summary","{\"project_id\":\"red\",\"summary\":\"birch|new\"}",false,false)
  let found = call(port,1,"recall","{\"query\":\"birch\",\"careful\":true,\"k\":200}",false,false)
  assert str_contains(found,"birch|new") && !str_contains(found,"old")
  let _ = call(port,1,"upkeep_done","{}",false,true)
  let _ = call(port,1,"upkeep_done","{}",false,false)
  let _ = call(port,1,"upkeep_done","{\"id\":\"1\"}",true,true)
  let _ = call(port,1,"update_summary","{\"summary\":\"password=demo\"}",true,true)
  let _ = call(port,1,"update_summary","{\"summary\":\"hello\",\"project_id\":\"blue\"}",true,false)
  let _ = call(port,1,"recall","{\"query\":\"x\",\"careful\":1}",true,false)
  let _ = call(port,1,"recall","{\"query\":\"x\",\"since\":\"2025-02-29\"}",true,true)
  let _ = call(port,1,"save","{\"content\":\"a\",\"type\":\"bad\"}",true,true)
  assert str_contains(wire(port,1,"{\"q\":1,\"q\":2}",200,false),"-32700")
  print_line("summary replacement, upkeep, schema, secrets PASS")
  let mut chunk = ""
  while str_len(chunk) < 511
    chunk = c(chunk,"m")
  end
  let value = c(chunk,c("☃",c(chunk," tulip")))
  let args = c("{\"type\":\"decision\",\"namespace\":\"demo/one\",\"project_id\":\"red\",\"content\":",c(json_quote(value),"}"))
  let saved = inner(call(port,1,"save",args,false,true))
  let rid = json_get_str(saved,"id")
  assert str_len(rid) > 0
  let start = c("{\"id\":",json_quote(rid))
  let a = inner(call(port,1,"open",c(start,"}"),false,true))
  let cursor = json_get_str(a,"cursor")
  assert str_len(cursor) > 0
  let continuation = c(",\"cursor\":",c(json_quote(cursor),"}"))
  let _ = call(port,1,"open",c("{\"id\":\"1\"",continuation),true,false)
  let _ = call(port,1,"open",c(start,",\"cursor\":\"4.fake\"}"),true,true)
  let b = inner(call(port,1,"open",c(start,continuation),false,false))
  let last = c(start,c(",\"cursor\":",c(json_quote(json_get_str(b,"cursor")),"}")))
  let z = inner(call(port,1,"open",last,false,true))
  assert str_contains(z,"\"cursor\":null")
  assert str_eq(value,c(json_get_str(a,"content"),c(json_get_str(b,"content"),json_get_str(z,"content"))))
  assert str_contains(call(port,1,"recall","{\"query\":\"tulip\",\"namespace\":\"demo/\",\"careful\":false}",false,true),"demo/one")
  assert str_contains(call(port,1,"recall","{\"query\":\"tulip\",\"namespace\":\"other\"}",false,false),"ABSTAIN")
  assert str_contains(call(port,2,"recall","{\"query\":\"tulip\"}",false,false),"ABSTAIN")
  assert str_contains(call(port,3,"recall","{\"query\":\"birch\"}",false,true),"ABSTAIN")
  print_line("three UTF-8 pages; project and tenant isolation PASS")
  return 0
end
fn imported(port: Int) -> Int effect[Io]
  let a = call(port,1,"recall","{\"query\":\"plum\",\"since\":\"2024-02-29\",\"until\":\"2024-02-29\"}",false,true)
  assert str_contains(a,"dayone") && !str_contains(a,"daytwo")
  let b = call(port,1,"recall","{\"query\":\"plum\",\"since\":\"2024-03-01\"}",false,false)
  assert str_contains(b,"daytwo") && !str_contains(b,"dayone")
  assert str_contains(call(port,1,"open","{\"id\":\"p1\"}",false,false),"dayone")
  print_line("inclusive UTC range after import and restart PASS")
  return 0
end
fn quant(a:List[Int],k:Int) -> Int effect[Pure]
  let mut i=0
  while i<len(a)
    let mut less=0
    let mut same=0
    let mut j=0
    while j<len(a)
      if a[j]<a[i]
        less=less+1
      else if a[j]==a[i]
        same=same+1
      end
      j=j+1
    end
    if less<k && k<=less+same
      return a[i]
    end
    i=i+1
  end
  return 0
end
fn timing(name:Str,data:List[Int]) -> Int effect[Io]
  let mut total=0
  let mut i=0
  while i<len(data)
    total=total+data[i]
    i=i+1
  end
  print_line(c(name,c(" n=20 p50_us=",c(format_int(quant(data,10)/1000),c(" p95_us=",c(format_int(quant(data,19)/1000),c(" serial_rps=",format_int(20000000000/total))))))))
  return 0
end
fn speed(port:Int,sse:Bool,start:Int) -> Int effect[Io]
  let mut misses:List[Int]=[]
  let mut hits:List[Int]=[]
  let mut i=0
  while i<=20
    let q=c("archive",format_int(start+i))
    let args=c("{\"query\":",c(json_quote(q),",\"k\":1}"))
    let a=clock_monotonic_ns()
    let x=call(port,1,"recall",args,false,sse)
    let b=clock_monotonic_ns()
    let y=call(port,1,"recall",args,false,sse)
    let z=clock_monotonic_ns()
    if !str_contains(x,c(q," vermilion "))
      print_line(q)
      print_line(x)
      return exit_code(41)
    end
    assert str_eq(x,y)
    if i>0
      misses=list_push(misses,b-a)
      hits=list_push(hits,z-b)
    end
    i=i+1
  end
  let name=if sse
    "SSE"
  else
    "JSON"
  end
  let _=timing(c(name," miss"),misses)
  return timing(c(name," hit"),hits)
end
fn contract(port:Int) -> Int effect[Io]
  let q="{\"query\":\"calypso\"}"
  let _=save(port,1,"The calypso archive number is 7319",false)
  let a=call(port,1,"recall",q,false,false)
  assert str_contains(a,"7319") && str_contains(inner(a),"\"recall_k\":50")
  assert str_eq(a,call(port,1,"recall",q,false,true))
  let _=call(port,1,"forget","{\"id\":1}",false,true)
  assert str_contains(call(port,1,"recall",q,false,false),"ABSTAIN")
  let _=call(port,1,"restore","{\"id\":1}",false,false)
  assert str_contains(call(port,1,"recall",q,false,true),"7319")
  let mut prefix="Introduction to archive cataloguing procedures. "
  let mut i=0
  while i<5
    prefix=c(prefix,prefix)
    i=i+1
  end
  let _=save(port,1,c(prefix,"At the watershed the guild uses passphrase juniperhill."),false)
  let doc=inner(call(port,1,"recall","{\"query\":\"juniperhill\",\"k\":1}",false,true))
  assert str_contains(doc,"HIT rank=1 id=4")
  let mut page=inner(call(port,1,"open","{\"id\":4}",false,false))
  i=0
  while i<3
    let token=json_get_str(page,"cursor")
    page=inner(call(port,1,"open",c("{\"id\":4,\"cursor\":",c(json_quote(token),"}")),false,true))
    i=i+1
  end
  assert str_contains(page,"juniperhill")
  print_line("gold exact 7319, k=50, cache write invalidation, hide/restore and long document fourth page PASS")
  return 0
end
fn main() -> Int effect[Io]
  let op = cli_arg(1)
  if str_eq(op,"prepare")
    return exit_code(prepare())
  end
  let port = readport("port")
  assert port > 0
  if str_eq(op,"contract")
    return exit_code(contract(port))
  end
  if str_eq(op,"bench")
    assert speed(port,false,1000)==0 && speed(port,true,2000)==0
    return exit_code(0)
  end
  if str_eq(op,"imported")
    return exit_code(imported(port))
  end
  assert check(port) == 0
  assert extended(port) == 0
  return exit_code(0)
end

