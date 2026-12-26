package dev.webshield.core;
import dev.webshield.api.*;import java.nio.file.*;import java.time.Instant;import java.util.concurrent.*;
final class JsonAuditLogger implements AutoCloseable{
 private final BlockingQueue<String>q=new ArrayBlockingQueue<>(10000);private final Thread worker;private final Path file;private volatile boolean open=true;
 JsonAuditLogger(Path file){this.file=file;worker=Thread.ofVirtual().name("webshield-log").start(this::run);}
 void log(WebRequest r,Decision d){if(!open)return;q.offer("{\"time\":\""+Instant.now()+"\",\"ip\":\""+s(r.clientIp())+"\",\"method\":\""+s(r.method())+"\",\"path\":\""+s(r.path())+"\",\"allowed\":"+d.allowed()+",\"status\":"+d.status()+",\"reason\":\""+s(d.reason())+"\",\"surge\":"+d.surgeMode()+"}");}
 private void run(){try{Files.createDirectories(file.toAbsolutePath().getParent());while(open||!q.isEmpty()){String v=q.poll(200,TimeUnit.MILLISECONDS);if(v!=null)Files.writeString(file,v+System.lineSeparator(),StandardOpenOption.CREATE,StandardOpenOption.APPEND);}}catch(Exception ignored){}}
 private static String s(String value){
  if(value==null)return "";
  StringBuilder out=new StringBuilder();
  for(int i=0;i<value.length();i++){
   char c=value.charAt(i);
   switch(c){
    case '"' -> out.append("\\\"");
    case '\\' -> out.append("\\\\");
    case '\b' -> out.append("\\b");
    case '\f' -> out.append("\\f");
    case '\n' -> out.append("\\n");
    case '\r' -> out.append("\\r");
    case '\t' -> out.append("\\t");
    default -> {if(c<0x20)out.append(String.format("\\u%04x",(int)c));else out.append(c);}
   }
  }
  return out.toString();
 }
 public void close(){open=false;try{worker.join(1500);}catch(InterruptedException e){Thread.currentThread().interrupt();}}
}
