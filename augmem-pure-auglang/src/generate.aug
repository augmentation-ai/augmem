module generator
fn join(a:Str,b:Str) -> Str effect[Pure]
  return str_concat(a,b)
end
fn main() -> Int effect[Io]
  let tenant=cli_arg(1)
  let project=cli_arg(2)
  let marker=cli_arg(3)
  let mut count=100000
  if str_eq(project,"blue")
    count=50000
  end
  let mut detail=""
  let mut j=0
  while j<6
    detail=join(detail,join(" Station reading ",join(format_int(j)," includes pressure, wind direction, humidity and calibration history. Retain the seasonal comparison for the next field inspection. ")))
    j=j+1
  end
  let scope=join(",\"tenant\":",join(json_quote(tenant),join(",\"project_id\":",json_quote(project))))
  let mut i=1
  while i<=count
    let id=format_int(i)
    let mut kind="fact"
    if i%7==0
      kind="decision"
    end
    let ns=join("station/",format_int(i%53))
    let body=join("archive",join(id,join(" ",join(marker,join(" Observation café in zone ",join(format_int(i%23),detail))))))
    let fields=join(",\"namespace\":",join(json_quote(ns),join(",\"type\":",json_quote(kind))))
    let head=join("{\"id\":\"r",join(id,join("\",\"ts\":",format_int(1700000000+i))))
    print_line(join(head,join(scope,join(fields,join(",\"content\":",join(json_quote(body),"}"))))))
    i=i+1
  end
  return exit_code(0)
end
