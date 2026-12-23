// Runner-only companion for the installed SCM test. Never creates a host route.
// Only the fixed one-byte fixture packet can be answered, on the in-memory TUN.
package main

import (
 "bufio"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/base64"
 "encoding/binary"
 "encoding/hex"
 "fmt"
 "os"
 "time"
 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun/tuntest"
)

func installed() {
 server,err:=ecdh.X25519().GenerateKey(rand.Reader);must(err)
 t:=tuntest.NewChannelTUN()
 bind:=&localBind{parser:conn.NewDefaultBind()}
 dev:=device.NewDevice(t.TUN(),bind,device.NewLogger(device.LogLevelSilent,""))
 defer dev.Close()
 must(dev.IpcSet("private_key="+hex.EncodeToString(server.Bytes())+"\nlisten_port=4434\n"))
 must(dev.Up())
 fmt.Println(base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()))
 in:=bufio.NewScanner(os.Stdin)
 if !in.Scan(){return}
 key,err:=base64.StdEncoding.DecodeString(in.Text());must(err)
 if len(key)!=32{os.Exit(4)}
 must(dev.IpcSet("public_key="+hex.EncodeToString(key)+"\nallowed_ip=10.77.1.3/32\n"))
 fmt.Println("PAIRED")
 for {
  select {
  case p:=<-t.Inbound:
   if len(p)!=29 || p[0]!=69 || p[9]!=17 || binary.BigEndian.Uint32(p[12:16])!=0x0a4d0103 ||
     binary.BigEndian.Uint32(p[16:20])!=0x0afdf102 || binary.BigEndian.Uint16(p[20:22])!=53420 ||
     binary.BigEndian.Uint16(p[22:24])!=53421 || p[28]!=71 {os.Exit(5)}
   q:=append([]byte(nil),p...)
   copy(q[12:16],p[16:20]);copy(q[16:20],p[12:16])
   copy(q[20:22],p[22:24]);copy(q[22:24],p[20:22])
   t.Outbound<-q
  case <-time.After(75*time.Second):return
  }
 }
}
