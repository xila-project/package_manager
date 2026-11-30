#[cfg(not(feature = "greeting"))]
compile_error!("the greeting feature is required");

fn main() {
    println!("Hello, Xila!");
}
