//! Normative `.hcs` Contract Parser, Linter, Compatibility Differ, Codegen & Polyglot Bundler CLI Command.

use crate::cli::print_banner;
use hyperii_bridge::export_legacy_bridge_manifest;
use hyperii_hcs::{
    diff_hcs_contracts, generate_contract_code, lint_hcs_contract, parse_hcs_contract,
    CodegenTarget,
};
use std::fs;

pub fn cmd_contract(args: &[String]) {
    print_banner();
    let sub = args.get(2).map(|s| s.as_str()).unwrap_or("lint");
    if sub == "diff" {
        let old_path = args
            .get(3)
            .map(|s| s.as_str())
            .unwrap_or("specs/contracts/commerce_and_agent.hcs");
        let new_path = args
            .get(4)
            .map(|s| s.as_str())
            .unwrap_or("specs/contracts/commerce_and_agent.hcs");
        let old_src = fs::read_to_string(old_path).expect("Failed to read old .hcs contract");
        let new_src = fs::read_to_string(new_path).expect("Failed to read new .hcs contract");
        let old_ast = parse_hcs_contract(&old_src).expect("Failed to parse old .hcs contract");
        let new_ast = parse_hcs_contract(&new_src).expect("Failed to parse new .hcs contract");
        match diff_hcs_contracts(&old_ast, &new_ast) {
            Ok(changes) => {
                println!(
                    "Contract Diff Status : COMPATIBLE ({} additive changes)",
                    changes.len()
                );
                for c in changes {
                    println!("  • {c}");
                }
            }
            Err(breaking) => {
                println!(
                    "Contract Diff Status : BREAKING ({} compatibility errors)",
                    breaking.len()
                );
                for b in breaking {
                    println!("  • {b}");
                }
                std::process::exit(1);
            }
        }
        return;
    }

    let path = args
        .get(3)
        .map(|s| s.as_str())
        .unwrap_or("specs/contracts/commerce_and_agent.hcs");
    let content = fs::read_to_string(path).expect("Failed to read .hcs contract file");
    let ast = parse_hcs_contract(&content).expect("Failed to parse .hcs contract");
    let schema_hex: String = ast.schema_id.iter().map(|b| format!("{:02x}", b)).collect();
    println!("Parsed Contract : {} (v{})", ast.contract_name, ast.version);
    println!(
        "Entity          : {} ({} operations)",
        ast.entity_name,
        ast.operations.len()
    );
    println!("BLAKE3 SchemaID : {}", schema_hex);
    match lint_hcs_contract(&ast) {
        Ok(warnings) => {
            println!("Lint Status     : PASS ({} warnings)", warnings.len());
        }
        Err(errs) => {
            println!("Lint Status     : FAILED ({:?})", errs);
            std::process::exit(1);
        }
    }
    if sub == "compile" || sub == "bridge" {
        println!("\nGenerated Legacy Bridge & Multi-Protocol Mapping Manifest:");
        println!("{}", export_legacy_bridge_manifest(&ast));
    } else if sub == "codegen" {
        let lang = args.get(4).map(|s| s.as_str()).unwrap_or("rust");
        let target = CodegenTarget::from_name(lang).expect("Invalid codegen target");
        let code = generate_contract_code(&ast, target);
        let out_file = args
            .iter()
            .position(|a| a == "--out" || a == "-o")
            .and_then(|idx| args.get(idx + 1));
        if let Some(file_path) = out_file {
            fs::write(file_path, &code)
                .expect("Failed to write generated contract code to output file");
            println!(
                "\nWrote Zero-Copy {:?} Contract Bindings to: {}",
                target, file_path
            );
        } else {
            println!("\nGenerated Zero-Copy {:?} Contract Bindings:", target);
            println!("{}", code);
        }
    } else if sub == "bundle" {
        let out_dir = args
            .iter()
            .position(|a| a == "--out-dir" || a == "-o")
            .and_then(|idx| args.get(idx + 1))
            .map(|s| s.as_str())
            .unwrap_or("target/contract_bundle");

        let root = std::path::Path::new(out_dir);
        let rust_dir = root.join("rust");
        let c99_dir = root.join("c99");
        let python_dir = root.join("python");
        let ts_dir = root.join("typescript");
        let cs_dir = root.join("csharp");

        fs::create_dir_all(&rust_dir).expect("Failed to create rust bundle dir");
        fs::create_dir_all(&c99_dir).expect("Failed to create c99 bundle dir");
        fs::create_dir_all(&python_dir).expect("Failed to create python bundle dir");
        fs::create_dir_all(&ts_dir).expect("Failed to create ts bundle dir");
        fs::create_dir_all(&cs_dir).expect("Failed to create cs bundle dir");

        let rust_code = generate_contract_code(&ast, CodegenTarget::Rust);
        let c99_code = generate_contract_code(&ast, CodegenTarget::C99);
        let python_code = generate_contract_code(&ast, CodegenTarget::Python);
        let ts_code = generate_contract_code(&ast, CodegenTarget::TypeScript);
        let cs_code = generate_contract_code(&ast, CodegenTarget::CSharp);

        fs::write(rust_dir.join("lib.rs"), &rust_code).expect("Failed to write Rust binding");
        fs::write(c99_dir.join("hyperii_contract.h"), &c99_code)
            .expect("Failed to write C99 binding");
        fs::write(python_dir.join("hyperii_contract.py"), &python_code)
            .expect("Failed to write Python binding");
        fs::write(ts_dir.join("hyperii_contract.ts"), &ts_code)
            .expect("Failed to write TS binding");
        fs::write(cs_dir.join("HyperIIContract.cs"), &cs_code).expect("Failed to write C# binding");

        let pkg_json = format!(
            "{{\n  \"name\": \"@hyperii/contract-{}\",\n  \"version\": \"3.0.0\",\n  \"description\": \"HyperII v3 Zero-Copy Contract Bindings\",\n  \"main\": \"hyperii_contract.ts\",\n  \"types\": \"hyperii_contract.ts\",\n  \"license\": \"Apache-2.0\"\n}}\n",
            ast.contract_name.to_lowercase()
        );
        fs::write(ts_dir.join("package.json"), pkg_json).expect("Failed to write package.json");

        let pyproject = format!(
            "[project]\nname = \"hyperii-contract-{}\"\nversion = \"3.0.0\"\ndescription = \"HyperII v3 Zero-Copy Contract Bindings\"\nreadme = \"README.md\"\nrequires-python = \">=3.10\"\nlicense = {{text = \"Apache-2.0\"}}\n",
            ast.contract_name.to_lowercase()
        );
        fs::write(python_dir.join("pyproject.toml"), pyproject)
            .expect("Failed to write pyproject.toml");

        let csproj = "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net9.0</TargetFramework>\n    <ImplicitUsings>enable</ImplicitUsings>\n    <Nullable>enable</Nullable>\n  </PropertyGroup>\n</Project>\n";
        fs::write(cs_dir.join("HyperIIContract.csproj"), csproj).expect("Failed to write csproj");

        let cmake = "cmake_minimum_required(VERSION 3.20)\nproject(HyperIIContract C)\nset(CMAKE_C_STANDARD 99)\nadd_library(hyperii_contract INTERFACE)\ntarget_include_directories(hyperii_contract INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})\n";
        fs::write(c99_dir.join("CMakeLists.txt"), cmake).expect("Failed to write CMakeLists.txt");

        println!(
            "\nMulti-Language Polyglot Contract Bundle successfully generated at: {}",
            out_dir
        );
        println!("  • [Rust]       : {}/rust/lib.rs", out_dir);
        println!(
            "  • [C99 / C++]  : {}/c99/hyperii_contract.h (+ CMakeLists.txt)",
            out_dir
        );
        println!(
            "  • [Python 3]   : {}/python/hyperii_contract.py (+ pyproject.toml)",
            out_dir
        );
        println!(
            "  • [TypeScript] : {}/typescript/hyperii_contract.ts (+ package.json)",
            out_dir
        );
        println!(
            "  • [.NET 9 C#]  : {}/csharp/HyperIIContract.cs (+ HyperIIContract.csproj)",
            out_dir
        );
    }
}
