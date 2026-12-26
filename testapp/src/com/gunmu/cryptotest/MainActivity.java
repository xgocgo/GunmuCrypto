package com.gunmu.cryptotest;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView tv = new TextView(this);
        tv.setTextSize(20f);
        tv.setPadding(60, 160, 60, 60);
        tv.setText("原始应用启动成功\n\n"
                + "资源名称: " + getString(R.string.app_name) + "\n"
                + "Application: " + getApplication().getClass().getName() + "\n"
                + "DEX 已由 loader 解密并加载");
        setContentView(tv);
    }
}
