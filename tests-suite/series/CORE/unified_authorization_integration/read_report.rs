//! Standalone report for read_lifecycle.rs. Compile with rustc --edition=2021.
//! Usage: read-report READ_CSV OUTPUT_DIR [HISTORICAL_DIR]
//! All times are monotonic wall-clock nanoseconds. Stage intervals are
//! exclusive adjacent boundaries. SQL durations are nested observations.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
struct Step {
    name: String,
    start: u64,
    ns: u64,
    sql_count: Option<u64>,
    sql_ns: Option<u64>,
}

#[derive(Debug, Default)]
struct Run {
    steps: Vec<Step>,
}

impl Run {
    fn total(&self) -> u64 {
        self.steps.iter().map(|s| s.ns).sum()
    }
    fn count(&self, name: &str) -> usize {
        self.steps.iter().filter(|s| s.name == name).count()
    }
}

fn number(s: &str) -> u64 {
    s.parse().expect("invalid unsigned integer")
}

fn optional(s: &str) -> Option<u64> {
    (!s.is_empty()).then(|| number(s))
}

fn percentile(values: &[u64], p: usize) -> u64 {
    assert!(!values.is_empty() && (1..=100).contains(&p));
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[(sorted.len() * p).div_ceil(100) - 1]
}

fn read(path: &Path) -> BTreeMap<(String, u64), Run> {
    let text = fs::read_to_string(path).expect("read input");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("mode,id,status,stage,start_ns,elapsed_ns,sql_count,sql_ns")
    );
    let mut runs: BTreeMap<(String, u64), Run> = BTreeMap::new();
    for line in lines {
        let columns: Vec<_> = line.split(',').collect();
        assert_eq!(columns.len(), 8, "invalid row {line}");
        assert_eq!(columns[2], "200", "failed request {line}");
        let run = runs
            .entry((columns[0].to_owned(), number(columns[1])))
            .or_default();
        let start = number(columns[4]);
        assert_eq!(start, run.total(), "noncontiguous stage {line}");
        run.steps.push(Step {
            name: columns[3].into(),
            start,
            ns: number(columns[5]),
            sql_count: optional(columns[6]),
            sql_ns: optional(columns[7]),
        });
    }
    runs
}

fn label(name: &str) -> &str {
    match name {
        "to_gateway" => "客户端到 Gateway",
        "gateway_request" => "解析网关请求",
        "jwt" => "JWT 校验",
        "claims" => "身份上下文",
        "gateway_sign" => "网关身份签名",
        "upstream_url" => "构造上游请求",
        "to_authority" => "进程内路由与调度",
        "directory" => "定位节点副本",
        "slot" => "进入授权引擎",
        "replica" => "获取本机根和会话",
        "scope" => "请求作用域建立",
        "handler" => "处理请求",
        "bind" => "绑定身份",
        "policy_request" => "构造策略请求",
        "first" => "开始授权捕获",
        "capture" => "读取授权事实",
        "evidence" => "处理证据",
        "proof" => "签名证明校验",
        "analyze" => "规则分析",
        "analysis_result" => "核对规则结果",
        "fence" => "登记和检查围栏",
        "second" => "第二次捕获",
        "compare" => "比较两次证据",
        "decision" => "生成决策与有效期",
        "validity" => "检查有效性",
        "serialize" => "序列化响应",
        "guard_body" => "取得交付许可",
        "release" => "释放作用域至客户端收到响应头",
        "gateway_headers" => "上游返回",
        "upstream_body" => "读取上游响应",
        "gateway_response" => "构造网关响应",
        "to_client" => "网关交回响应",
        "client_body" => "读取响应体",
        _ => name,
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn historical(dir: &Path) -> String {
    let mut rows = String::from("source,stage,samples,p50_ns,p95_ns,p99_ns\n");
    if let Ok(data) = fs::read_to_string(dir.join("comparison.csv")) {
        for row in data.lines().skip(1) {
            let c: Vec<_> = row.split(',').collect();
            if c.len() == 6 && c[2] == "original_e" {
                writeln!(
                    rows,
                    "historical_{},original_e,{},{},{},{}",
                    c[0], c[1], c[3], c[4], c[5]
                )
                .unwrap();
            }
        }
    }
    if let Ok(data) = fs::read_to_string(dir.join("latencies.csv")) {
        for row in data.lines().skip(1) {
            let c: Vec<_> = row.split(',').collect();
            if c.len() >= 5 && c[0] == "hot" {
                writeln!(
                    rows,
                    "historical_http,client_total,{},{},{},{}",
                    c[1], c[2], c[3], c[4]
                )
                .unwrap();
            }
        }
    }
    rows
}

fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    assert!(
        (3..=4).contains(&args.len()),
        "read-report READ_CSV OUTPUT_DIR [HISTORICAL_DIR]"
    );
    let runs = read(Path::new(&args[1]));
    let output = Path::new(&args[2]);
    fs::create_dir_all(output).expect("create output");
    let mut modes: BTreeMap<&str, Vec<(u64, &Run)>> = BTreeMap::new();
    for ((mode, id), run) in &runs {
        modes.entry(mode).or_default().push((*id, run));
    }
    let hot = modes.get("hot").expect("missing hot requests");
    for (_, run) in hot {
        for stage in ["scope", "jwt", "replica", "capture", "analyze", "release"] {
            assert_eq!(run.count(stage), 1, "hot {stage} count");
        }
        assert_eq!(run.count("second"), 0, "hot second capture");
        assert_eq!(run.count("proof"), 0, "hot signed-proof path");
        assert_eq!(run.count("compare"), 0, "hot comparison");
        assert!(
            run.steps.iter().all(|s| s.sql_count == Some(0)),
            "hot SQL event"
        );
    }
    let mut summary = String::from("mode,samples,p50_ns,p95_ns,p99_ns,max_ns,selected_id\n");
    let mut stages =
        String::from("mode,stage,samples,calls_min,calls_max,p50_ns,p95_ns,p99_ns,max_ns\n");
    for (mode, group) in &modes {
        let mut sorted = group.clone();
        sorted.sort_by_key(|(id, run)| (run.total(), *id));
        let times: Vec<_> = sorted.iter().map(|(_, r)| r.total()).collect();
        let selected = sorted[(sorted.len() - 1) / 2].0;
        writeln!(
            summary,
            "{mode},{},{},{},{},{},{selected}",
            times.len(),
            percentile(&times, 50),
            percentile(&times, 95),
            percentile(&times, 99),
            times.iter().max().unwrap()
        )
        .unwrap();
        let mut names = BTreeMap::<&str, Vec<(u64, u64)>>::new();
        for (_, run) in group {
            let mut sums = BTreeMap::<&str, (u64, u64)>::new();
            for s in &run.steps {
                let entry = sums.entry(&s.name).or_default();
                entry.0 += 1;
                entry.1 += s.ns;
            }
            for (name, pair) in sums {
                names.entry(name).or_default().push(pair);
            }
        }
        for (name, entries) in names {
            let ns: Vec<_> = entries.iter().map(|x| x.1).collect();
            let calls: Vec<_> = entries.iter().map(|x| x.0).collect();
            writeln!(
                stages,
                "{mode},{name},{},{},{},{},{},{},{}",
                entries.len(),
                calls.iter().min().unwrap(),
                calls.iter().max().unwrap(),
                percentile(&ns, 50),
                percentile(&ns, 95),
                percentile(&ns, 99),
                ns.iter().max().unwrap()
            )
            .unwrap();
        }
    }
    fs::write(output.join("summary.csv"), summary).unwrap();
    fs::write(output.join("stages.csv"), stages).unwrap();
    let mut hot_sorted = hot.clone();
    hot_sorted.sort_by_key(|(id, run)| (run.total(), *id));
    let (id, run) = hot_sorted[(hot_sorted.len() - 1) / 2];
    let mut selected = String::from("id,stage,start_ns,exclusive_ns,sql_count,sql_ns\n");
    let mut svg = String::from("<svg xmlns='http://www.w3.org/2000/svg' width='1000' ");
    let height = 135 + run.steps.len() * 40;
    write!(svg, "height='{height}' viewBox='0 0 1000 {height}'><rect width='100%' height='100%' fill='#eef3f7'/><g font-family='system-ui,sans-serif' fill='#172d42'><text x='28' y='38' font-size='25'>正常本人读取 · 样本 {id}</text><text x='28' y='70' font-size='15'>完整请求 {} ns · 相邻边界独占墙钟 · 每行一次边界</text>", run.total()).unwrap();
    let mut body = String::new();
    for (i, s) in run.steps.iter().enumerate() {
        let y = 100 + i * 40;
        let sql_count = s.sql_count.map(|v| v.to_string()).unwrap_or_default();
        let sql_ns = s.sql_ns.map(|v| v.to_string()).unwrap_or_default();
        writeln!(
            selected,
            "{id},{},{},{},{sql_count},{sql_ns}",
            s.name, s.start, s.ns
        )
        .unwrap();
        write!(svg, "<rect x='22' y='{y}' width='956' height='35' rx='5' fill='white'/><text x='36' y='{}' font-size='14'>{:02} · {} ({})</text><text x='956' y='{}' text-anchor='end' font-size='15'>{} ns</text>", y+23, i+1, escape(label(&s.name)), escape(&s.name), y+23, s.ns).unwrap();
        write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{sql_count}</td><td>{sql_ns}</td></tr>",
            escape(label(&s.name)),
            escape(&s.name),
            s.ns
        )
        .unwrap();
    }
    svg.push_str("</g></svg>");
    fs::write(output.join("selected.csv"), selected).unwrap();
    fs::write(output.join("flow.svg"), &svg).unwrap();
    let hist = args
        .get(3)
        .map(|p| historical(Path::new(p)))
        .unwrap_or_else(|| "source,stage,samples,p50_ns,p95_ns,p99_ns\n".into());
    fs::write(output.join("comparison.csv"), &hist).unwrap();
    let html = format!(
        r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>授权生命周期</title><style>body{{font:15px system-ui;max-width:1000px;margin:2em auto;padding:0 1em;color:#172d42;background:#f4f7fa}}table{{border-collapse:collapse;width:100%;background:white}}td,th{{text-align:left;padding:.5em;border-bottom:1px solid #d9e3eb}}code,pre{{font-family:monospace}}svg{{width:100%;height:auto}}h2{{margin-top:2em}}</style>
<h1>正常本人读取生命周期</h1><p>客户端通过回环 HTTP 访问网关，节点内直接调用授权服务。热路径 {n} 次。按总耗时选择真实中位请求 {id}，耗时 {total} ns。分段为相邻探针的墙钟时间，包含探针与调度开销。</p>
<p>每个请求建立并释放一次作用域，校验一次 JWT，取得一次副本，捕获一次证据并分析一次规则。未触发内部证据验签和二次比较。SQLx 查询事件 0 次。以上结论仅限本次测试探针覆盖的路径。内部 Hash、其他签名、分配和硬件缓存次数未测。</p>
<h2>请求流程</h2>{svg}<h2>所选请求的独占阶段</h2><table><tr><th>阶段</th><th>边界</th><th>ns</th><th>SQLx 次数</th><th>SQLx ns</th></tr>{body}</table>
<h2>分布与历史</h2><p>见 summary.csv、stages.csv、comparison.csv。历史 DarkStar original_e 是纯内存基准，历史 HTTP 是两跳回环请求，两者不可直接计算加速比。SQLx 时间嵌套于阶段，不从墙钟中重复相加。空单元格表示未测。</p><pre>{hist}</pre></html>"#,
        n = hot.len(),
        total = run.total(),
        hist = escape(&hist)
    );
    fs::write(output.join("flow.html"), html).unwrap();
}
