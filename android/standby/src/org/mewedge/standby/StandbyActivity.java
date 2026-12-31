package org.mewedge.standby;

import android.app.Activity;
import android.content.*;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.*;
import android.os.*;
import android.view.*;
import android.widget.*;

/** Foreground-only rehearsal. No sockets, persistent authorization or device identifiers. */
public final class StandbyActivity extends Activity {
    private final Readiness gate = new Readiness();
    private final Handler main = new Handler(Looper.getMainLooper());
    private ConnectivityManager cm;
    private PowerManager power;
    private TextView state, note, charging, wifi, temperature;
    private Button toggle;
    private CheckBox owner;
    private boolean active, visible, plugged;
    private long consentNetwork;
    private final int ink=0xff103b37, good=0xff00775c, muted=0xff516767, warn=0xffa84912;

    private final BroadcastReceiver battery = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent i) {
            int status = i.getIntExtra(BatteryManager.EXTRA_STATUS,-1);
            plugged = i.getIntExtra(BatteryManager.EXTRA_PLUGGED,0)>0 &&
                (status==BatteryManager.BATTERY_STATUS_CHARGING || status==BatteryManager.BATTERY_STATUS_FULL);
            refresh(false);
        }
    };
    private final ConnectivityManager.NetworkCallback networks = new ConnectivityManager.NetworkCallback(){
        @Override public void onLost(Network n){
            if (consentNetwork==n.getNetworkHandle()) reset();
            refresh(false);
        }
        @Override public void onAvailable(Network n){ refresh(false); }
        @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c){
            if (!safe(c) && consentNetwork==n.getNetworkHandle()) reset();
            refresh(false);
        }
    };
    private final PowerManager.OnThermalStatusChangedListener thermal = level -> {
        if (level>=PowerManager.THERMAL_STATUS_MODERATE) reset();
        refresh(false);
    };

    private boolean safe(NetworkCapabilities c){
        return c!=null && c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            && !c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
    }

    private void reset(){
        active=false;
        consentNetwork=0;
        gate.stop();
        owner.setChecked(false);
    }

    private void refresh(boolean request){
        if (!visible) return;
        Network n=cm.getActiveNetwork();
        long handle=n==null?0:n.getNetworkHandle();
        boolean network=n!=null && safe(cm.getNetworkCapabilities(n)) && !cm.isActiveNetworkMetered();
        int level=power.getCurrentThermalStatus();
        boolean cool=level>=0 && level<PowerManager.THERMAL_STATUS_MODERATE;
        boolean ready=network && plugged && cool;
        if (!ready || (consentNetwork!=0 && consentNetwork!=handle)) reset();
        boolean accepted=owner.isChecked() && consentNetwork==handle && handle!=0;
        active=request ? gate.arm(handle,plugged,network,cool,accepted)
                       : gate.observe(handle,plugged,network,cool,accepted);
        result(charging,plugged,"已接通","请接入电源");
        result(wifi,network,"非计费 Wi-Fi","请检查网络");
        result(temperature,cool,"正常","等待降温");
        state.setText(active?"正在待机演练":ready?"设备已就绪":"待机条件未满足");
        note.setText(active?"离开页面或任一条件变化，演练将停止。":
            !network?"请连接可联网的非计费 Wi-Fi，并关闭 VPN。":
            !plugged?"充电或接电满电后可继续。":!cool?"设备降温后请重新确认。":"确认本机和当前网络的使用授权后开始。");
        owner.setEnabled(ready && !active);
        toggle.setEnabled(active || (ready && accepted));
        toggle.setText(active?"停止演练":"开始待机演练");
        toggle.setBackground(shape(active?0xffa03c25:toggle.isEnabled()?good:0xffdce6e3,14));
        toggle.setTextColor(toggle.isEnabled()?Color.WHITE:muted);
    }

    @Override protected void onResume(){
        super.onResume();
        visible=true;
        registerReceiver(battery,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        cm.registerDefaultNetworkCallback(networks,main);
        power.addThermalStatusListener(getMainExecutor(),thermal);
        refresh(false);
    }

    @Override protected void onPause(){
        visible=false;
        reset();
        plugged=false;
        cm.unregisterNetworkCallback(networks);
        power.removeThermalStatusListener(thermal);
        unregisterReceiver(battery);
        super.onPause();
    }

    private int dp(int n){return Math.round(getResources().getDisplayMetrics().density*n);}
    private GradientDrawable shape(int color,int radius){
        GradientDrawable g=new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radius));
        return g;
    }
    private LinearLayout stack(LinearLayout parent,int color,int gap){
        LinearLayout v=new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        v.setPadding(dp(20),dp(16),dp(20),dp(16));
        v.setBackground(shape(color,21));
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);
        p.topMargin=dp(gap);
        parent.addView(v,p);
        return v;
    }
    private TextView text(LinearLayout v,String label,int size,int color,boolean bold){
        TextView t=new TextView(this);
        t.setText(label);
        t.setTextColor(color);
        t.setTextSize(size);
        if(bold)t.setTypeface(null,1);
        t.setPadding(0,dp(5),0,dp(5));
        v.addView(t);
        return t;
    }
    private TextView row(LinearLayout v,String title){
        LinearLayout r=new LinearLayout(this);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setMinimumHeight(dp(53));
        v.addView(r,new LinearLayout.LayoutParams(-1,-2));
        TextView name=text(r,title,15,ink,false);
        name.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        return text(r,"",14,good,true);
    }
    private void result(TextView t,boolean ok,String yes,String no){
        t.setText(ok?yes:no);
        t.setTextColor(ok?good:warn);
    }

    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);
        cm=getSystemService(ConnectivityManager.class);
        power=getSystemService(PowerManager.class);
        ScrollView root=new ScrollView(this);
        root.setBackgroundColor(0xfff2f6f5);
        root.setOnApplyWindowInsetsListener((v,i)->{
            v.setPadding(0,i.getSystemWindowInsetTop(),0,i.getSystemWindowInsetBottom());
            return i;
        });
        LinearLayout page=new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(20),dp(18),dp(20),dp(20));
        root.addView(page);
        text(page,"MewEdge   /   备用设备",18,ink,true);
        LinearLayout hero=stack(page,ink,16);
        text(hero,"仅本机检查  ·  不转发流量",13,0xff9fe3c5,true);
        state=text(hero,"",25,Color.WHITE,true);
        state.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        note=text(hero,"",14,0xffdaeeeb,false);
        LinearLayout checks=stack(page,Color.WHITE,16);
        charging=row(checks,"外接电源");
        wifi=row(checks,"当前网络");
        temperature=row(checks,"设备温度");
        owner=new CheckBox(this);
        owner.setText("我已获准使用本机和当前家庭 Wi-Fi");
        owner.setTextColor(ink);
        owner.setSaveEnabled(false);
        owner.setPadding(dp(6),dp(19),0,dp(19));
        owner.setOnClickListener(v->{
            Network n=cm.getActiveNetwork();
            consentNetwork=n==null || !owner.isChecked()?0:n.getNetworkHandle();
            refresh(false);
        });
        page.addView(owner);
        toggle=new Button(this);
        toggle.setOnClickListener(v->{if(active){reset(); refresh(false);}else refresh(true);});
        page.addView(toggle,new LinearLayout.LayoutParams(-1,dp(55)));
        text(page,"仅在此页面演练。不会加入调度、获得积分或保存网络名称。",13,muted,false);
        setContentView(root);
        if (Build.VERSION.SDK_INT>=30) {
            getWindow().getInsetsController().setSystemBarsAppearance(
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS);
        }
    }
}
