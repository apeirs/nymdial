//! The page: one HTML file with the whole table in it, one stylesheet, one script. Nothing from anywhere else, and the
//! content security policy holds the browser to that.
//!
//! Node operators choose some of these values themselves, so every one goes through [`esc`], and the script only ever
//! reads and moves rows that are already there.

use std::fmt::Write;

use nymdial::health::{clean, Entry, ExitList, State, Step, StepResult};
use time::macros::format_description;
use time::OffsetDateTime;

pub const STYLE: &str = include_str!("style.css");
pub const SCRIPT: &str = include_str!("app.js");

const LABELS: [&str; 4] = ["Handshake", "DNS", "TLS 443", "TLS 50002"];

/// Text for HTML, in an element or in a quoted attribute.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in clean(s, 400).chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&#39;",
            c => out.push(c),
        }
    }
    out
}

fn minute(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!("[year]-[month]-[day] [hour]:[minute]"))
        .unwrap_or_default()
}

/// `2026-12-26T04:17:00Z`, for a `datetime` attribute.
fn iso(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z"))
        .unwrap_or_default()
}

fn cell(label: &str, s: &Step) -> String {
    let (class, text, sort) = match (s.result, s.seconds) {
        (StepResult::Ok, Some(x)) => ("yes", format!("{x:.1}&nbsp;s"), x),
        (StepResult::Failed, _) => ("no", "failed".into(), 1e6),
        _ => ("none", "not run".into(), 1e7),
    };
    let via = s.via.as_ref().map(|v| format!(" title=\"{}\"", esc(v))).unwrap_or_default();
    format!("<td class=\"step {class}\" data-label=\"{label}\" data-sort=\"{sort:.2}\"{via}>{text}</td>")
}

/// Lower sorts first: what is wrong comes before what works.
fn rank(s: State) -> u8 {
    match s {
        State::Failed => 0,
        State::Partial => 1,
        State::Unknown => 2,
        State::Ok => 3,
    }
}

fn row(e: &Entry, in_this_pass: bool) -> String {
    let state = e.state.as_str();
    let country = e.country.as_deref().map(esc).unwrap_or_else(|| "–".into());
    let mut why = String::new();
    for (label, s) in LABELS.iter().zip(e.steps.all()) {
        if let Some(error) = &s.error {
            let _ = write!(why, "<p>{label}: {}</p>", esc(error));
        }
    }
    let (good, good_sort) = match e.last_good {
        Some(t) => (minute(t), t.unix_timestamp()),
        None => ("not yet seen".into(), 0),
    };
    let mut r = format!(
        "<tr data-state=\"{state}\" data-pass=\"{}\">\
         <td class=\"node\" data-sort=\"{id}\"><b>{id}</b> <span class=\"key\" title=\"{key}\">{short}</span></td>\
         <td class=\"country\" data-sort=\"{country}\">{country}</td>\
         <td class=\"state\" data-sort=\"{}\"><span class=\"{state}\">{state}</span></td>",
        if in_this_pass { "now" } else { "earlier" },
        rank(e.state),
        id = e.node_id,
        key = esc(&e.identity),
        short = esc(&e.identity.chars().take(8).collect::<String>()),
    );
    for (label, s) in LABELS.iter().zip(e.steps.all()) {
        r += &cell(label, s);
    }
    let _ = writeln!(
        r,
        "<td class=\"date\" data-label=\"Last good, UTC\" data-sort=\"{good_sort}\">{good}</td>\
         <td class=\"date\" data-label=\"Measured, UTC\" data-sort=\"{}\">{}</td>\
         <td class=\"why\">{why}</td></tr>",
        e.checked_at.unix_timestamp(),
        minute(e.checked_at),
    );
    r
}

pub fn render(l: &ExitList) -> String {
    let now = |e: &&Entry| e.checked_at >= l.run.started_at;
    let count = |s: State| l.exits.iter().filter(now).filter(|e| e.state == s).count();
    let earlier = l.exits.len() - l.exits.iter().filter(now).count();
    let mut exits: Vec<&Entry> = l.exits.iter().collect();
    exits.sort_by_key(|e| (!now(e), rank(e.state), e.node_id));
    let rows: String = exits.iter().map(|e| row(e, now(e))).collect();
    let numbers: String = [State::Ok, State::Partial, State::Failed, State::Unknown]
        .iter()
        .filter(|s| **s != State::Unknown || count(**s) > 0)
        .map(|s| format!("<li class=\"{0}\"><b>{1}</b> {0}</li>", s.as_str(), count(*s)))
        .collect();
    let columns: String = ["Node", "Country", "State"]
        .iter()
        .chain(&LABELS)
        .chain(&["Last good, UTC", "Measured, UTC"])
        .map(|c| format!("<th scope=\"col\"><button type=\"button\">{c}</button></th>"))
        .collect();
    let country_count = {
        let mut c: Vec<_> = l.exits.iter().filter(now).filter_map(|e| e.country.as_deref()).collect();
        c.sort();
        c.dedup();
        c.len()
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; script-src 'self'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="description" content="Which IP Packet Router exits of the Nym mixnet worked when they were last tried, measured once a day.">
<title>Nym exit health</title>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="style.css">
<script src="app.js" defer></script>
</head>
<body>
<header>
<h1>Nym exit health</h1>
<p>Which IP Packet Router exits of the Nym mixnet worked when they were last tried. Measured once a day.</p>
</header>
<main>
<p id="stale" role="alert" hidden></p>
<ul class="numbers" aria-label="Exits in this pass, by state">{numbers}</ul>
<p>Measured <time id="when" datetime="{iso}">{when} UTC</time><span id="age"></span>, {probed} exits in {countries} countries, in {minutes}.</p>
<noscript><p>Sorting, filters and the check for old data need JavaScript. Without it, compare the date above with today: after 48 hours the list is too old to use.</p></noscript>
<form class="controls" id="controls" hidden>
<label>Find <input type="search" id="find" placeholder="node id, key or country" autocomplete="off"></label>
<label>State <select id="state"><option value="">all</option><option>ok</option><option>partial</option><option>failed</option><option>unknown</option></select></label>
<label class="sort">Sort by <select id="sort"></select></label>
<label class="check"><input type="checkbox" id="earlier"> also show {earlier} earlier results</label>
</form>
<p id="shown" role="status"></p>
<table id="exits">
<thead><tr>{columns}<th scope="col">What went wrong</th></tr></thead>
<tbody>
{rows}</tbody>
</table>
<section>
<h2>How it is measured</h2>
<p>For each exit: a new mixnet client and the handshake with the exit, a DNS lookup through it, then a TLS connection to one host on port 443 and to a public Electrum server on port 50002. Each port has a second host, for when the first one is down. If something fails, the exit gets one more try with a new client, usually through another entry gateway. Exits that failed, but not in the previous list, are tried once more at the end in the same way.</p>
<dl>
<dt>ok</dt><dd>Every step worked.</dd>
<dt>partial</dt><dd>Tunnel and DNS work, but one of the two ports doesn't.</dd>
<dt>failed</dt><dd>No tunnel, no DNS, or neither port. Also exits that the Nym directory scores below 50 %: clients don't route to those. <a href="https://github.com/apeirs/nymdial">nymdial</a> can skip these.</dd>
<dt>unknown</dt><dd>Not measured, because something failed before the exit was reached. Says nothing about the exit.</dd>
</dl>
<p>Every node that runs an IP Packet Router is tried, whether it holds the exit role at that moment or not: Nym hands out the roles again every hour. Earlier results are exits that weren't in the directory during the last pass; they stay here for a week. One pass from one place is a sample: an exit can fail here and work for you, and the other way round. Countries are what the operators declare.</p>
<p><b>Is one of these nodes yours, and the result looks wrong?</b> <a href="https://github.com/apeirs/nymdial/issues">Open an issue</a> with the node id, and I will look at it. The result itself only changes with a new measurement: every exit is tried again in each daily pass.</p>
<p>The data: <a href="exits.json">exits.json</a> (format version {schema}). The probe: <a href="https://github.com/apeirs/nymdial">github.com/apeirs/nymdial</a>, exit_health {version}. This is not a Nym project. The page sets no cookies and loads nothing from other sites.</p>
</section>
</main>
</body>
</html>
"#,
        iso = iso(l.generated_at),
        when = minute(l.generated_at),
        probed = l.run.probed,
        countries = country_count,
        minutes = match (l.run.seconds / 60.0).round() {
            m if m > 1.0 => format!("{m:.0} minutes"),
            _ => "a minute".into(),
        },
        schema = l.schema,
        version = esc(&l.probe_version),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use nymdial::health::{Run, Steps};
    use std::time::Duration;
    use time::macros::datetime;

    const EVIL: &str = "\"><script>alert('x')</script><img src=x onerror=alert(1)>&\u{202e}";

    fn list() -> ExitList {
        let at = datetime!(2026-12-26 04:20 UTC);
        let bad = Step::failed(Duration::from_secs(9), EVIL);
        let mut via = Step::ok(Duration::from_secs(1), Some(EVIL));
        via.seconds = Some(1.25);
        let e = Entry {
            node_id: 7,
            identity: EVIL.into(),
            address: EVIL.into(),
            country: Some(EVIL.into()),
            version: EVIL.into(),
            ips: vec![],
            state: State::Partial,
            checked_at: at,
            last_good: None,
            attempts: 2,
            steps: Steps { handshake: via.clone(), dns: via.clone(), tls_443: via, tls_50002: bad },
        };
        let mut old = e.clone();
        old.checked_at = datetime!(2026-12-25 04:20 UTC);
        old.last_good = Some(old.checked_at);
        ExitList {
            schema: 1,
            generated_at: at,
            probe_version: EVIL.into(),
            run: Run {
                valid: true,
                problems: vec![],
                started_at: datetime!(2026-12-26 04:10 UTC),
                seconds: 600.0,
                in_directory: 1,
                probed: 1,
                concurrency: 4,
            },
            exits: vec![e, old],
        }
    }

    #[test]
    fn escapes() {
        assert_eq!(esc("a<b>&\"c'"), "a&lt;b&gt;&amp;&quot;c&#39;");
        assert_eq!(esc("&lt;"), "&amp;lt;");
        assert_eq!(esc("GR"), "GR");
        assert_eq!(esc("\u{202e}\n"), "\u{fffd}\u{fffd}");
    }

    #[test]
    fn nothing_from_an_operator_becomes_markup() {
        let html = render(&list());
        // the page's own script element, and nothing else
        assert_eq!(html.matches("<script").count(), 1);
        assert!(!html.contains("<img") && !html.contains("alert('") && !html.contains('\u{202e}'));
        assert_eq!(html.matches("<tr ").count(), 2);
        // Every attribute value ends where it should: in each tag, quotes come in pairs and hold no angle brackets.
        for tag in html.split('<').skip(1).map(|t| t.split('>').next().unwrap()) {
            assert_eq!(tag.matches('"').count() % 2, 0, "{tag}");
        }
        assert!(html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
    }

    #[test]
    fn counts_only_this_pass_and_says_when() {
        let html = render(&list());
        assert!(html.contains("<b>1</b> partial") && html.contains("<b>0</b> ok"), "{html}");
        assert!(html.contains("datetime=\"2026-12-26T04:20:00Z\""));
        assert!(html.contains("also show 1 earlier results"));
        assert!(html.contains("data-pass=\"now\"") && html.contains("data-pass=\"earlier\""));
    }

    #[test]
    fn loads_nothing_from_other_sites() {
        let html = render(&list());
        for part in html.split("src=\"").skip(1).chain(html.split("rel=\"stylesheet\" href=\"").skip(1)) {
            assert!(part.starts_with("app.js") || part.starts_with("style.css"), "{}", &part[..40]);
        }
        assert!(!STYLE.contains("url(") && !STYLE.contains("@import"));
        assert!(!SCRIPT.contains("http") && !SCRIPT.contains("innerHTML"));
    }
}
