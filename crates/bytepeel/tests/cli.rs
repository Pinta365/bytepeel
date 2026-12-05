use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &[u8]) -> (i32, Vec<u8>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bytepeel"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The CLI may exit (e.g. on a usage error) before reading stdin.
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        out.stdout,
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn help() {
    let (code, out, _) = run(&["--help"], b"");
    assert_eq!(code, 0);
    assert!(String::from_utf8(out).unwrap().contains("USAGE"));
}

#[test]
fn json_from_hex_stdin() {
    let (code, out, _) = run(&[], b"08 96 01\n");
    assert_eq!(code, 0);
    let s = String::from_utf8(out).unwrap();
    assert!(s.starts_with(r#"{"codec":"hex""#), "{s}");
    assert!(s.contains(r#""uint":"150""#), "{s}");
}

#[test]
fn get_raw_payload() {
    let (code, out, _) = run(&["--get", "3.1", "--format=raw"], b"1a03089601");
    assert_eq!(code, 0);
    assert_eq!(out, vec![0x96, 0x01]);
}

#[test]
fn tree_format() {
    let (code, out, _) = run(&["--format", "tree"], b"089601");
    assert_eq!(code, 0);
    assert!(String::from_utf8(out).unwrap().contains("#1 VARINT"));
}

#[test]
fn usage_error_is_json_exit_2() {
    let (code, _, err) = run(&["--bogus"], b"");
    assert_eq!(code, 2);
    assert!(err.contains(r#""code":"USAGE""#), "{err}");
    let (code, _, err) = run(&["--format", "bogus"], b"00");
    assert_eq!(code, 2);
    assert!(err.contains("expected json|tree|raw"), "{err}");
}

#[test]
fn raw_without_get_writes_the_innermost_layer() {
    // base64 -> text: the whole decoded text, not the 1024-char preview.
    let text = "x".repeat(3000);
    let b64 = core_b64(text.as_bytes());
    let (code, out, err) = run(&["--format", "raw"], b64.as_bytes());
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, text.as_bytes());
    // hex -> protobuf: the decoded bytes.
    let (code, out, err) = run(&["--format", "raw"], b"1a03089601");
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, [0x1a, 0x03, 0x08, 0x96, 0x01]);
    // No layer at all: the input itself.
    let (code, out, err) = run(&["--in", "raw", "--format", "raw"], &[0x08, 0x96, 0x01]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, [0x08, 0x96, 0x01]);
}

fn core_b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() {
                A[(n >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    s
}

#[test]
fn forced_decode_error_exit_1() {
    let (code, _, err) = run(&["--in", "hex", "--as", "protobuf"], b"0a05666f");
    assert_eq!(code, 1);
    assert!(err.contains(r#""code":"TRUNCATED_FIELD""#), "{err}");
    assert!(err.contains(r#""offset":0"#), "{err}");
}

#[test]
fn missing_file_is_io_error() {
    let (code, _, err) = run(&["/nonexistent/bytepeel-test"], b"");
    assert_eq!(code, 2);
    assert!(err.contains(r#""code":"IO""#), "{err}");
}

#[test]
fn der_get_and_raw() {
    // SEQUENCE { INTEGER 5, OCTET STRING "hi" }
    let (code, out, _) = run(
        &["--get", "0.1", "--format", "raw"],
        b"3007 020105 04026869",
    );
    assert_eq!(code, 0);
    assert_eq!(out, b"hi");
    let (code, out, _) = run(&["--get", "0.0"], b"3007 020105 04026869");
    assert_eq!(code, 0);
    assert!(String::from_utf8(out).unwrap().contains(r#""int":"5""#));
    let (code, _, err) = run(&["--get", "0", "--format", "raw"], b"3007 020105 04026869");
    assert_eq!(code, 1);
    assert!(err.contains("NO_PAYLOAD"), "{err}");
}

#[test]
fn forced_der_error() {
    let (code, _, err) = run(&["--in", "hex", "--as", "der"], b"3080020105");
    assert_eq!(code, 1);
    assert!(err.contains(r#""code":"INDEFINITE_LENGTH","#), "{err}");
}

#[test]
fn set_rewrites_in_place_style() {
    let (code, out, err) = run(&["set", "3.1=300000"], b"1a 03 08 96 01\n");
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, b"1a 04 08 e0 a7 12\n");
    // Several assignments apply in order.
    let (code, out, _) = run(&["set", "1=2", "2=str:hi"], b"0801 1200");
    assert_eq!(code, 0);
    // Hex keeps its 2-byte token grouping across the whole layer.
    assert_eq!(out, b"0802 1202 6869");
    // Options may come before the subcommand.
    let (code, out, _) = run(&["--in", "hex", "set", "1=3"], b"0801");
    assert_eq!(code, 0);
    assert_eq!(out, b"0803");
}

#[test]
fn set_errors() {
    let (code, _, err) = run(&["set"], b"0801");
    assert_eq!(code, 2);
    assert!(err.contains("USAGE"), "{err}");
    let (code, _, err) = run(&["set", "1=notavalue"], b"0801");
    assert_eq!(code, 2);
    assert!(err.contains(r#""code":"BAD_VALUE""#), "{err}");
    let (code, _, err) = run(&["set", "1=\"x\""], b"0801");
    assert_eq!(code, 1);
    assert!(err.contains(r#""code":"TYPE_MISMATCH""#), "{err}");
    let (code, _, err) = run(&["set", "1=1", "--get", "1"], b"0801");
    assert_eq!(code, 2);
    assert!(err.contains("USAGE"), "{err}");
}

#[test]
fn set_on_cbor_and_msgpack() {
    // CBOR {"id": 7} as hex text -> id = 300, hex style kept.
    let (code, out, err) = run(&["set", "id=300"], b"a1 62 69 64 07\n");
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, b"a1 62 69 64 19 01 2c\n");
    // MessagePack {"a": [1, 2]} -> a.1 = null
    let (code, out, _) = run(&["set", "a.1=null"], b"81a16192 0102");
    assert_eq!(code, 0);
    assert_eq!(out, b"81a16192 01c0");
    // sint is protobuf-only.
    let (code, _, err) = run(&["set", "id=sint:1"], b"a162696407");
    assert_eq!(code, 1);
    assert!(err.contains(r#""code":"TYPE_MISMATCH""#), "{err}");
}

#[test]
fn set_on_der() {
    // SEQUENCE { INTEGER 5 } as hex -> 65537; the SEQUENCE length follows.
    let (code, out, err) = run(&["set", "0.0=65537"], b"30 03 02 01 05\n");
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, b"30 05 02 03 01 00 01\n");
    let (code, _, err) = run(&["set", "0=1"], b"30 03 02 01 05");
    assert_eq!(code, 1);
    assert!(err.contains(r#""code":"TYPE_MISMATCH""#), "{err}");
}

#[test]
fn set_add_and_delete() {
    // Edits apply in order: add field 3, delete field 2.
    let (code, out, err) = run(
        &["set", "3+=42", "--del", "2"],
        b"08 96 01 12 03 66 6f 6f\n",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, b"08 96 01 18 2a\n");
    // --del may come before set.
    let (code, out, _) = run(&["--del", "1", "set"], b"08 01 10 02");
    assert_eq!(code, 0);
    assert_eq!(out, b"10 02");
    // CBOR: add a key, insert into an array, delete from it.
    let (code, out, _) = run(
        &["set", "b+=true", "a.1+=9", "--del", "a.0"],
        b"a1 61 61 82 01 02",
    );
    assert_eq!(code, 0);
    assert_eq!(out, b"a2 61 61 82 09 02 61 62 f5");
    // --del without set is a usage error.
    let (code, _, err) = run(&["--del", "1"], b"0801");
    assert_eq!(code, 2);
    assert!(err.contains("USAGE"), "{err}");
}

#[test]
fn jwt_get_claims_and_parts() {
    let token = b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhXG5iIiwiZXhwIjoxfQ._wA";
    let (code, out, _) = run(&["--get", "payload.sub"], token);
    assert_eq!(code, 0);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "{\"part\":\"payload\",\"index\":1,\"path\":\"sub\",\"range\":[7,13],\"value\":\"a\\nb\"}\n"
    );
    // Raw: a JSON string is unescaped; a whole part is its decoded bytes.
    let (_, out, _) = run(&["--get", "payload.sub", "--format", "raw"], token);
    assert_eq!(out, b"a\nb");
    let (_, out, _) = run(&["--get", "signature", "--format", "raw"], token);
    assert_eq!(out, b"\xff\x00");
    let (_, out, _) = run(&["--get", "header.alg", "--format", "tree"], token);
    assert_eq!(out, b"header.alg = \"HS256\"\n");
    let (code, _, err) = run(&["--get", "payload.nope"], token);
    assert_eq!(code, 1);
    assert!(err.contains("PATH_NOT_FOUND"), "{err}");
}

#[test]
fn max_items_limits_and_lifts() {
    // A CBOR array of 300 zeros needs 301 items.
    let mut arr = vec![0x99, 0x01, 0x2c];
    arr.resize(3 + 300, 0);
    let (code, out, _) = run(&["--in", "raw", "--max-items", "100"], &arr);
    assert_eq!(code, 0);
    let s = String::from_utf8(out).unwrap();
    assert!(
        s.starts_with(r#"{"codec":"bytes""#) && s.contains("TOO_MANY_ITEMS"),
        "{s}"
    );
    let (_, out, _) = run(&["--in", "raw", "--max-items", "301"], &arr);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .starts_with(r#"{"codec":"cbor""#)
    );
    let (code, _, err) = run(&["--in", "raw", "--as", "cbor", "--max-items", "5"], &arr);
    assert_eq!(code, 1);
    assert!(err.contains("TOO_MANY_ITEMS"), "{err}");
}

#[test]
fn get_crosses_formats() {
    // {"p": h'0a03666f6f'}: protobuf inside a CBOR byte string.
    let cbor = b"a1 61 70 45 0a 03 66 6f 6f";
    let (code, out, _) = run(&["--get", "p.1", "--format", "raw"], cbor);
    assert_eq!(code, 0);
    assert_eq!(out, b"foo");
    let (_, out, _) = run(&["--get", "p.1"], cbor);
    let s = String::from_utf8(out).unwrap();
    assert!(s.starts_with(r#"{"field":1,"wire":"LEN""#), "{s}");
}

#[test]
fn set_crosses_formats() {
    // Protobuf inside a CBOR byte string: change one field, add another.
    let (code, out, err) = run(
        &["set", "p.1=300", "p.2+=\"hi\""],
        b"a1 61 70 43 08 96 01\n",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, b"a1 61 70 47 08 ac 02 12 02 68 69\n");
}

#[test]
fn mcp_server_session() {
    let dir = std::env::temp_dir().join(format!("bytepeel-mcp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out_file = dir.join("out.hex");
    let _ = std::fs::remove_file(&out_file);
    let out_path = out_file.to_str().unwrap().replace('\\', "\\\\");
    let session = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"peel","arguments":{"input":"1a03089601","get":"3.1"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"set","arguments":{"input":"a1 61 70 43 08 96 01","edits":[{"path":"p.1","value":300},{"op":"add","path":"p.2","value":"\"hi\""}]}}}"#.to_string(),
        format!(r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"set","arguments":{{"input":"089601","edits":[{{"path":"1","value":1}}],"output_file":"{out_path}"}}}}}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"set","arguments":{{"input":"089601","edits":[{{"path":"1","value":2}}],"output_file":"{out_path}"}}}}}}"#),
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"peel","arguments":{"input":"1a03089601","get":"3.9"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":9,"method":"nope"}"#.to_string(),
        "{broken".to_string(),
    ]
    .join("\n");
    let (code, out, err) = run(&["mcp"], session.as_bytes());
    assert_eq!(code, 0, "{err}");
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    // One response per request; the notification gets none.
    assert_eq!(lines.len(), 10, "{out}");
    assert!(lines[0].contains(r#""id":1,"result":{"protocolVersion":"2024-11-05""#));
    assert!(lines[1].contains(r#""name":"peel""#) && lines[1].contains(r#""name":"set""#));
    assert!(lines[2].contains(r#"\"uint\":\"150\""#) && lines[2].contains(r#""isError":false"#));
    assert!(
        lines[3].contains(r#"a1 61 70 47 08 ac 02 12 02 68 69"#),
        "{}",
        lines[3]
    );
    assert!(lines[4].contains(r#"\"bytes\":4"#), "{}", lines[4]);
    assert_eq!(std::fs::read(&out_file).unwrap(), b"0801");
    // An existing output file is not replaced without overwrite.
    assert!(lines[5].contains("already exists") && lines[5].contains(r#""isError":true"#));
    assert_eq!(std::fs::read(&out_file).unwrap(), b"0801");
    assert!(lines[6].contains("PATH_NOT_FOUND") && lines[6].contains(r#""isError":true"#));
    assert!(lines[7].contains(r#""id":8,"error":{"code":-32602"#));
    assert!(lines[8].contains(r#""id":9,"error":{"code":-32601"#));
    assert!(lines[9].contains(r#""id":null,"error":{"code":-32700"#));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mcp_raw_payload_is_text_or_hex() {
    let bin = std::env::temp_dir().join(format!("bytepeel-mcp-raw-{}.bin", std::process::id()));
    std::fs::write(&bin, [0x08, 0x96, 0x01]).unwrap();
    let bin_path = bin.to_str().unwrap().replace('\\', "\\\\");
    let call = |id: u32, args: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"peel","arguments":{args}}}}}"#
        )
    };
    let session = [
        // Field 2 holds "hi\n" (printable text), field 1 holds 01 02 (not).
        call(
            1,
            r#"{"input":"0a020102120368690a","get":"2","format":"raw"}"#,
        ),
        call(
            2,
            r#"{"input":"0a020102120368690a","get":"1","format":"raw"}"#,
        ),
        // Binary set output 08 01 is valid UTF-8 but has control chars: hex.
        call(
            3,
            &format!(r#"{{"file":"{bin_path}","edits":[{{"path":"1","value":1}}]}}"#),
        )
        .replace("\"peel\"", "\"set\""),
        // Without get: the innermost layer's bytes (base64 "hi\n" -> text).
        call(4, r#"{"input":"aGkK","in":"base64","format":"raw"}"#),
    ]
    .join("\n");
    let (code, out, err) = run(&["mcp"], session.as_bytes());
    assert_eq!(code, 0, "{err}");
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4, "{out}");
    assert!(
        lines[0].contains(r#"{\"encoding\":\"text\",\"data\":\"hi\\n\"}"#),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains(r#"{\"encoding\":\"hex\",\"data\":\"0102\"}"#),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].contains(r#"{\"encoding\":\"hex\",\"data\":\"0801\"}"#),
        "{}",
        lines[2]
    );
    assert!(
        lines[3].contains(r#"{\"encoding\":\"text\",\"data\":\"hi\\n\"}"#),
        "{}",
        lines[3]
    );
    std::fs::remove_file(&bin).unwrap();
}
