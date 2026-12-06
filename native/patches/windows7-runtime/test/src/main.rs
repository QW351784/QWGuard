use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::Duration;

fn main() {
    println!("hello x64 runtime");
    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let mut hs = Vec::new();
    for i in 0..4 {
        let p = pair.clone();
        hs.push(thread::spawn(move || {
            let (m, cv) = &*p;
            let mut started = m.lock().unwrap();
            while !*started { started = cv.wait(started).unwrap(); }
            println!("thread {} woke", i);
        }));
    }
    thread::sleep(Duration::from_millis(50));
    {
        let (m, cv) = &*pair;
        let mut started = m.lock().unwrap();
        *started = true;
        cv.notify_all();
    }
    for h in hs { h.join().unwrap(); }

    let rw = Arc::new(RwLock::new(5i32));
    let rw2 = rw.clone();
    thread::spawn(move || { *rw2.write().unwrap() += 1; }).join().unwrap();
    println!("rw = {}", *rw.read().unwrap());

    let q = Arc::new((Mutex::new(Vec::<i32>::new()), Condvar::new()));
    let q2 = q.clone();
    let c = thread::spawn(move || {
        let (m, cv) = &*q2;
        let mut v = m.lock().unwrap();
        while v.is_empty() { v = cv.wait(v).unwrap(); }
        println!("got {:?}", *v);
    });
    {
        let (m, cv) = &*q;
        let mut v = m.lock().unwrap();
        v.push(42);
        cv.notify_one();
    }
    c.join().unwrap();
    println!("ok");
}
