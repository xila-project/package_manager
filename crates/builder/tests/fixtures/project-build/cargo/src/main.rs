#[cfg(not(feature = "greeting"))]
compile_error!("the greeting feature is required");

mod note;

fn main() {
    println!("Hello, Xila!");
}
