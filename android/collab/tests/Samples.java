package org.mewedge.collab.trial;

import android.database.Cursor;
import android.database.MatrixCursor;
import android.graphics.Bitmap;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsProvider;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import java.io.*;
import java.util.UUID;

// Debug build only. DocumentsUI can select a synthetic image and create
// exported copies here without reading any personal media or shared storage.
public final class Samples extends DocumentsProvider {
    static final String ROOT="trial";
    static final String IMAGE="MewEdge-test.png";
    private File dir;
    @Override public boolean onCreate(){
        dir=new File(getContext().getFilesDir(),"trial-documents");
        if(!dir.isDirectory() && !dir.mkdir())return false;
        File sample=new File(dir,IMAGE);
        if(!sample.exists()){
            try(FileOutputStream out=new FileOutputStream(sample)){
                Bitmap b=Bitmap.createBitmap(960,540,Bitmap.Config.ARGB_8888);
                b.eraseColor(0xff236955);
                b.compress(Bitmap.CompressFormat.PNG,100,out);
                b.recycle();
            }catch(IOException e){return false;}
        }
        return true;
    }
    private File checked(String id)throws FileNotFoundException {
        if(!IMAGE.equals(id)&&!id.matches("export-[0-9a-f-]{36}\\.(jpg|bin)"))throw new FileNotFoundException();
        return new File(dir,id);
    }
    private static void add(MatrixCursor c,Object... entries){
        Object[] values=new Object[c.getColumnCount()];
        for(int i=0;i<entries.length;i+=2){
            int index=c.getColumnIndex((String)entries[i]);
            if(index>=0)values[index]=entries[i+1];
        }
        c.addRow(values);
    }
    @Override public Cursor queryRoots(String[] fields){
        MatrixCursor c=new MatrixCursor(fields!=null?fields:new String[]{Root.COLUMN_ROOT_ID,Root.COLUMN_DOCUMENT_ID,Root.COLUMN_TITLE,Root.COLUMN_FLAGS,Root.COLUMN_MIME_TYPES,Root.COLUMN_ICON});
        add(c,Root.COLUMN_ROOT_ID,ROOT,Root.COLUMN_DOCUMENT_ID,ROOT,Root.COLUMN_TITLE,"MewEdge Trial",
            Root.COLUMN_FLAGS,Root.FLAG_LOCAL_ONLY|Root.FLAG_SUPPORTS_CREATE|Root.FLAG_SUPPORTS_IS_CHILD,
            Root.COLUMN_MIME_TYPES,"*/*",Root.COLUMN_ICON,android.R.drawable.ic_menu_save);
        return c;
    }
    private static MatrixCursor docs(String[] fields){
        return new MatrixCursor(fields!=null?fields:new String[]{Document.COLUMN_DOCUMENT_ID,Document.COLUMN_MIME_TYPE,Document.COLUMN_FLAGS,Document.COLUMN_DISPLAY_NAME,Document.COLUMN_SIZE,Document.COLUMN_LAST_MODIFIED});
    }
    private void doc(MatrixCursor c,String id)throws FileNotFoundException{
        boolean root=ROOT.equals(id);
        File f=root?dir:checked(id);
        if(!f.exists())throw new FileNotFoundException();
        String mime=root?Document.MIME_TYPE_DIR:IMAGE.equals(id)?"image/png":id.endsWith(".jpg")?"image/jpeg":"application/octet-stream";
        add(c,Document.COLUMN_DOCUMENT_ID,id,Document.COLUMN_MIME_TYPE,mime,Document.COLUMN_DISPLAY_NAME,root?"MewEdge Trial":id,
            Document.COLUMN_FLAGS,root?Document.FLAG_DIR_SUPPORTS_CREATE:IMAGE.equals(id)?0:Document.FLAG_SUPPORTS_WRITE,
            Document.COLUMN_SIZE,f.length(),Document.COLUMN_LAST_MODIFIED,f.lastModified());
    }
    @Override public Cursor queryDocument(String id,String[] fields)throws FileNotFoundException{
        MatrixCursor c=docs(fields);doc(c,id);return c;
    }
    @Override public Cursor queryChildDocuments(String parent,String[] fields,String sort)throws FileNotFoundException{
        if(!ROOT.equals(parent))throw new FileNotFoundException();
        MatrixCursor c=docs(fields);
        for(String id:dir.list())doc(c,id);
        return c;
    }
    @Override public boolean isChildDocument(String parent,String id){
        try{return ROOT.equals(parent) && checked(id).isFile();}catch(FileNotFoundException e){return false;}
    }
    @Override public String createDocument(String parent,String mime,String name)throws FileNotFoundException{
        if(!ROOT.equals(parent))throw new FileNotFoundException();
        String id="export-"+UUID.randomUUID()+("image/jpeg".equals(mime)?".jpg":".bin");
        try{if(!checked(id).createNewFile())throw new IOException();}catch(IOException e){throw new FileNotFoundException();}
        return id;
    }
    @Override public ParcelFileDescriptor openDocument(String id,String mode,CancellationSignal signal)throws FileNotFoundException{
        if(IMAGE.equals(id)&&!"r".equals(mode))throw new FileNotFoundException();
        return ParcelFileDescriptor.open(checked(id),ParcelFileDescriptor.parseMode(mode));
    }
}
