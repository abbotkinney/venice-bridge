// Compatibility JNI boundary for the recovered FTW Ring phone runtime.
// The legacy Kotlin package name is retained so existing ClownCore declarations
// continue to resolve; product naming is Venice Voice / FTW Ring at the UI layer.
#![cfg(target_os = "android")]

use crate::node;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jint, jlong};
use jni::JNIEnv;

fn to_java(env: &JNIEnv, out: Option<Vec<u8>>) -> jbyteArray {
    match out {
        Some(v) => env.byte_array_from_slice(&v).map(|a| a.into_raw()).unwrap_or(std::ptr::null_mut()),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_clowncall_android_core_ClownCore_nativeCall(
    mut env: JNIEnv, _class: JClass, op: jint, num: jlong, text: JString, data: JByteArray,
) -> jbyteArray {
    let text: String = if text.is_null() { String::new() } else {
        env.get_string(&text).map(String::from).unwrap_or_default()
    };
    let data: Vec<u8> = if data.is_null() { Vec::new() } else {
        env.convert_byte_array(&data).unwrap_or_default()
    };
    to_java(&env, node::call(op, num, &text, &data))
}

#[no_mangle]
pub extern "system" fn Java_com_clowncall_android_core_ClownCore_nativePoll(
    env: JNIEnv, _class: JClass, timeout_ms: jint,
) -> jbyteArray {
    to_java(&env, node::poll(timeout_ms.max(0) as u64))
}
