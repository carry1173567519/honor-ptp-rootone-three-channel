package rikka.shizuku;

/* JADX INFO: loaded from: classes.dex */
public final class Shizuku$$ExternalSyntheticLambda0 implements Runnable {
    public final Shizuku.OnBinderReceivedListener f$0;

    public Shizuku$$ExternalSyntheticLambda0(Shizuku.OnBinderReceivedListener onBinderReceivedListener) {
        this.f$0 = onBinderReceivedListener;
    }

    @Override // java.lang.Runnable
    public final void run() {
        this.f$0.onBinderReceived();
    }
}
