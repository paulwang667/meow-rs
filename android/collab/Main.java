package org.mewedge.collab.trial;

import android.app.Activity;
import android.content.*;
import android.net.*;
import android.os.Bundle;
import android.webkit.*;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.util.concurrent.*;

public final class Main extends Activity {
    static { System.loadLibrary("meow_collab_android"); }
    private static native String start(Context context,String ip, String cache);
    private static native void stop();
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private WebView view;
    private String panel, authorization, operation, record, current;
    private ValueCallback<Uri[]> chooser;
    private boolean saving;
    private ConnectivityManager network;
    private Network wifi;
    private ConnectivityManager.NetworkCallback guard;

    private void message(String text) {
        runOnUiThread(() -> Toast.makeText(this,text,Toast.LENGTH_LONG).show());
    }

    @Override public void onCreate(Bundle ignored) {
        super.onCreate(ignored);
        network = getSystemService(ConnectivityManager.class);
        wifi = network.getActiveNetwork();
        NetworkCapabilities caps = network.getNetworkCapabilities(wifi);
        LinkProperties links = network.getLinkProperties(wifi);
        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && links != null) {
            for (LinkAddress addr: links.getLinkAddresses()) {
                InetAddress ip = addr.getAddress();
                if (ip instanceof Inet4Address && ip.isSiteLocalAddress()) {
                    guard = new ConnectivityManager.NetworkCallback() {
                        @Override public void onLost(Network n) {
                            if (wifi.equals(n)) runOnUiThread(() -> finish());
                        }
                        @Override public void onAvailable(Network n) {
                            if (!wifi.equals(n)) runOnUiThread(() -> finish());
                        }
                    };
                    network.registerDefaultNetworkCallback(guard);
                    IO.execute(() -> {
                        String url = start(getApplicationContext(),ip.getHostAddress(),new File(getNoBackupFilesDir(),"collab").getAbsolutePath());
                        runOnUiThread(() -> open(url));
                    });
                    return;
                }
            }
        }
        message("请连接可用的局域网 Wi-Fi 后重试");
        finish();
    }

    private Intent document(String action) {
        Intent intent=new Intent(action);
        if(Trial.INSPECT){
            intent.putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI,
                android.provider.DocumentsContract.buildDocumentUri("org.mewedge.collab.trial.documents","trial"));
        }
        return intent;
    }

    private void open(String url) {
        if (isFinishing() || isDestroyed()) return;
        if (url == null) {message("本机协同服务启动失败");finish();return;}
        panel = url.substring(0,url.indexOf('#'));
        authorization = url.substring(url.indexOf('#')+1);
        WebView.setWebContentsDebuggingEnabled(Trial.INSPECT);
        view = new WebView(this);
        view.setOnApplyWindowInsetsListener((v,insets)->{
            android.graphics.Insets bars=insets.getInsets(android.view.WindowInsets.Type.systemBars());
            v.setPadding(bars.left,bars.top,bars.right,bars.bottom);
            return insets;
        });
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(false);
        view.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest r){return true;}
            @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest r){
                String dst=r.getUrl().toString();
                if(dst.startsWith(panel) || dst.startsWith("blob:"+panel)) return null;
                return new WebResourceResponse("text/plain","utf-8",null);
            }
        });
        view.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onShowFileChooser(WebView v,ValueCallback<Uri[]> cb,FileChooserParams params){
                if(chooser!=null) chooser.onReceiveValue(null);
                chooser=cb;
                startActivityForResult(document(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                    .putExtra(Intent.EXTRA_ALLOW_MULTIPLE,params.getMode()==FileChooserParams.MODE_OPEN_MULTIPLE),1);
                return true;
            }
        });
        view.addJavascriptInterface(new Export(),"MewExport");
        setContentView(view);
        view.loadUrl(url);
    }

    public final class Export {
        @JavascriptInterface public void copyCode(String code){
            runOnUiThread(()->getSystemService(ClipboardManager.class)
                .setPrimaryClip(ClipData.newPlainText("本机设备码",code)));
        }
        @JavascriptInterface public void save(String op,String id,String session){
            if(!op.matches("file|fetch") || !id.matches("[0-9a-f]{32}") || !session.matches("[0-9a-f]{32}"))return;
            runOnUiThread(()->{
                if(saving)return;
                saving=true;
                operation=op; record=id; current=session;
                boolean jpeg=op.equals("fetch");
                startActivityForResult(document(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType(jpeg?"image/jpeg":"application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE,id+(jpeg?".jpg":".bin")),2);
            });
        }
    }

    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        Uri uri=result==RESULT_OK && data!=null?data.getData():null;
        if(uri!=null && !"content".equals(uri.getScheme())) uri=null;
        if(request==1 && chooser!=null){
            Uri[] selected=uri==null?null:new Uri[]{uri};
            ClipData items=result==RESULT_OK && data!=null?data.getClipData():null;
            if(items!=null){
                int count=items.getItemCount();
                selected=null;
                if(count<=8){
                    selected=new Uri[count];
                    for(int i=0;i<count;i++){
                        Uri item=items.getItemAt(i).getUri();
                        if(item==null || !"content".equals(item.getScheme())){selected=null;break;}
                        selected[i]=item;
                    }
                }else message("每批最多 8 个文件");
            }
            chooser.onReceiveValue(selected); chooser=null;
        }
        if(request==2){
            saving=false;
            final Uri dest=uri;
            final String op=operation,id=record,session=current;
            if(dest!=null)IO.execute(()->export(dest,op,id,session));
        }
    }
    private void export(Uri dest,String op,String id,String session){
        HttpURLConnection c=null;
        try {
            c=(HttpURLConnection)new URL(panel+"api").openConnection(java.net.Proxy.NO_PROXY);
            c.setRequestMethod("POST");
            c.setInstanceFollowRedirects(false);
            c.setReadTimeout(50000);
            c.setRequestProperty("X-Panel",authorization); c.setRequestProperty("X-Session",session);
            c.setRequestProperty("X-Op",op); c.setRequestProperty("X-Id",id);
            if(c.getResponseCode()!=200)throw new IOException();
            try(InputStream input=c.getInputStream(); OutputStream output=getContentResolver().openOutputStream(dest)){
                byte[] block=new byte[65536];
                int n;
                while((n=input.read(block))!=-1)output.write(block,0,n);
            }
            if(Trial.INSPECT && "org.mewedge.collab.trial.documents".equals(dest.getAuthority())){
                try(InputStream input=getContentResolver().openInputStream(dest)){
                    java.security.MessageDigest digest=java.security.MessageDigest.getInstance("SHA-256");
                    byte[] block=new byte[65536];
                    int n,count=0;
                    while((n=input.read(block))!=-1){digest.update(block,0,n);count+=n;}
                    String hash=String.format(java.util.Locale.ROOT,"%064x",new java.math.BigInteger(1,digest.digest()));
                    int bytes=count;
                    runOnUiThread(()->{if(view!=null)view.evaluateJavascript(
                        "document.body.dataset.exported='"+bytes+"-"+hash+"'",null);});
                }
            }
            message("已保存");
        }catch(Exception e){message("保存失败，请检查会话或存储空间");}
        finally{if(c!=null)c.disconnect();}
    }

    @Override protected void onStop(){
        super.onStop();
        if(!saving && chooser==null)finish();
    }
    @Override protected void onDestroy(){
        if(guard!=null)network.unregisterNetworkCallback(guard);
        if(view!=null){view.destroy();view=null;}
        IO.execute(Main::stop);
        super.onDestroy();
    }
}
