use std::io::Read;
fn main() {
    let id = std::env::args().nth(1).unwrap();
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).unwrap();
    let mut p = tree_sitter::Parser::new();
    p.set_language(&codeforge_languages::frontend(id.parse().unwrap()).grammar("")).unwrap();
    let t = p.parse(&s, None).unwrap();
    println!("{}", t.root_node().to_sexp());
}
