use super::*;
pub(super) fn protector(
    jvm: jni::JavaVM,
    callback: Global<JObject<'static>>,
) -> Arc<dyn crate::tun::SocketProtector> {
    let jvm = Arc::new(jvm);
    let callback = Arc::new(callback);
    // Socket protector calls VpnService.protect() to exempt sockets from VPN routing
    Arc::new(FnSocketProtector::new(move |fd: i32| {
        protect(&jvm, &callback, fd)
    }))
}
fn protect(jvm: &jni::JavaVM, callback: &Global<JObject<'static>>, fd: i32) -> io::Result<()> {
    let protect_ok = common::with_callback(|| invoke(jvm, callback, fd))?;
    if protect_ok {
        Ok(())
    } else {
        Err(std::io::Error::other("VpnService.protect() returned false"))
    }
}
fn invoke(jvm: &jni::JavaVM, callback: &Global<JObject<'static>>, fd: i32) -> io::Result<bool> {
    jvm.attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<bool> {
        let v = env.call_method(
            callback,
            jni::jni_str!("protect"),
            jni::jni_sig!("(I)Z"),
            &[JValue::Int(fd)],
        )?;
        Ok(v.z().unwrap_or(false))
    })
    .map_err(|e| std::io::Error::other(e.to_string()))
}
