#include <jni.h>
#include <node.h>
#include <unistd.h>
#include <cstring>
#include <string>
#include <vector>

extern "C" JNIEXPORT jintArray JNICALL
Java_dev_mnesic_mobile_NodeBridge_nativeCreatePipe(JNIEnv* env, jobject /* thiz */) {
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) {
        return nullptr;
    }
    jintArray arr = env->NewIntArray(2);
    if (!arr) {
        close(fds[0]);
        close(fds[1]);
        return nullptr;
    }
    jint vals[2] = {fds[0], fds[1]};
    env->SetIntArrayRegion(arr, 0, 2, vals);
    return arr;
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_mnesic_mobile_NodeBridge_nativeStartNode(
    JNIEnv* env,
    jobject /* thiz */,
    jobjectArray arguments
) {
    const jsize argc = env->GetArrayLength(arguments);
    std::vector<std::string> storage;
    storage.reserve(static_cast<size_t>(argc));

    size_t totalBytes = 0;
    for (jsize i = 0; i < argc; ++i) {
        auto jstr = static_cast<jstring>(env->GetObjectArrayElement(arguments, i));
        const char* chars = env->GetStringUTFChars(jstr, nullptr);
        storage.emplace_back(chars ? chars : "");
        totalBytes += storage.back().size() + 1;
        env->ReleaseStringUTFChars(jstr, chars);
        env->DeleteLocalRef(jstr);
    }

    // node::Start requires contiguous argv buffer
    std::vector<char> contiguous(totalBytes);
    std::vector<char*> argv(static_cast<size_t>(argc));
    char* cursor = contiguous.data();
    for (size_t i = 0; i < storage.size(); ++i) {
        argv[i] = cursor;
        std::memcpy(cursor, storage[i].c_str(), storage[i].size() + 1);
        cursor += storage[i].size() + 1;
    }

    return node::Start(static_cast<int>(argc), argv.data());
}
