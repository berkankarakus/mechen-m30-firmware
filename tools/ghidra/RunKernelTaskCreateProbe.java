// Execute kernel.drv op 0x4a; lookup, fill and task-create helpers are synthetic.
import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.exec.SleighProgramCompiler;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.*;

public class RunKernelTaskCreateProbe extends GhidraScript {
    static final long ENTRY=0x9944L, STOP=0x700100L, RAM=0x9fc10000L;
    static final int RAM_SIZE=0x20000, ID=3, STACK_SIZE=0x4b0;
    static final long STACK_TOP=0x9fc1bdf0L, STACK_BASE=STACK_TOP-STACK_SIZE;
    static final long REC=0x9fc21000L, TASK_TABLE=0xbfc19934L;
    static final long LOOKUP=0x0fc196d0L, FILL=0xbfc045f4L, TASK_CREATE=0xbfc069e0L;
    static final long CANARY=STACK_TOP, CANARY_VALUE=0x13579bdfL;
    static final byte[] RET={(byte)0xa0,(byte)0xe8};
    static final String SHA="58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";
    PcodeEmulator emu; PcodeThread<byte[]> t; SleighLanguage lang; AddressSpace mem;
    Register isa,relp,ra,v0,a0,a1,a2,a3; List<String> calls=new ArrayList<>(); boolean lookup=false,fill=false,create=false;
    void req(boolean b,String s)throws Exception{if(!b)throw new Exception(s);}
    String hash(byte[] b)throws Exception{byte[] d=MessageDigest.getInstance("SHA-256").digest(b);StringBuilder s=new StringBuilder();for(byte x:d)s.append(String.format("%02x",x&255));return s.toString();}
    long reg(Register r){return Utils.bytesToLong(t.getState().getVar(r,Reason.INSPECT),r.getMinimumByteSize(),lang.isBigEndian())&0xffffffffL;}
    long word(long p){return Utils.bytesToLong(t.getState().getVar(mem,p,4,true,Reason.INSPECT),4,lang.isBigEndian())&0xffffffffL;}
    byte[] read(long p,int n){return t.getState().getVar(mem,p,n,true,Reason.INSPECT);}
    void put(long p,byte[] b){emu.getSharedState().setVar(mem,p,b.length,true,b);}
    void putWord(long p,long v){put(p,new byte[]{(byte)v,(byte)(v>>>8),(byte)(v>>>16),(byte)(v>>>24)});}
    void storeLE(byte[] b,int p,long v,int n){for(int i=0;i<n;i++)b[p+i]=(byte)(v>>>(8*i));}
    long mode(Register r){RegisterValue v=t.getContext().getRegisterValue(r);return v.getUnsignedValueIgnoreMask().longValue()&1;}
    void ret(long result)throws Exception{long r=reg(ra);req((r&1)==1,String.format("untagged helper RA %08x",r));t.getState().setVar(v0,emu.getArithmetic().fromConst(result,v0.getMinimumByteSize()));t.stepInstruction();req((t.getCounter().getOffset()&0xffffffffL)==(r&~1L),"helper return pc mismatch");req(mode(isa)==1,"helper return not MIPS16");}
    @Override public void run()throws Exception{
        req(getScriptArgs().length>=1&&getScriptArgs().length<=4,"usage: RunKernelTaskCreateProbe.java HASH_MATCHING_KERNEL.DRV [SYNTHETIC_LOOKUP_SLOT] [TASK_ID] [ENTRY_A3_SENTINEL]");
        int taskSlot=getScriptArgs().length==2?(int)Long.decode(getScriptArgs()[1]).longValue():2;
        if(getScriptArgs().length>=3)taskSlot=(int)Long.decode(getScriptArgs()[1]).longValue();
        long taskSlotUnsigned=Integer.toUnsignedLong(taskSlot);
        int taskId=getScriptArgs().length>=3?(int)Long.decode(getScriptArgs()[2]).longValue():ID;
        long entryA3=getScriptArgs().length==4?Long.decode(getScriptArgs()[3]).longValue()&0xffffffffL:0;
        byte[] kernel=Files.readAllBytes(Paths.get(getScriptArgs()[0]));req(hash(kernel).equals(SHA),"kernel hash mismatch");
        lang=(SleighLanguage)currentProgram.getLanguage();mem=lang.getDefaultSpace();
        isa=lang.getRegister("ISA_MODE");relp=lang.getRegister("RELP");ra=lang.getRegister("ra");v0=lang.getRegister("v0");a0=lang.getRegister("a0");a1=lang.getRegister("a1");a2=lang.getRegister("a2");a3=lang.getRegister("a3");
        emu=new PcodeEmulator(lang);emu.getSharedState().setVar(mem,0x7000,kernel.length,true,kernel);
        put(RAM,new byte[RAM_SIZE]);
        byte[] stackSeed=new byte[STACK_SIZE];Arrays.fill(stackSeed,(byte)0xa5);put(STACK_BASE,stackSeed);putWord(CANARY,CANARY_VALUE);byte[] tableSeed=new byte[0x500];Arrays.fill(tableSeed,(byte)0xa5);put(TASK_TABLE,tableSeed);
        putWord(REC,0xbfc27735L);putWord(REC+4,0x9fc21b08L);putWord(REC+8,STACK_TOP);put(REC+12,new byte[]{(byte)STACK_SIZE,(byte)(STACK_SIZE>>>8),0,0});
        for(long p:new long[]{LOOKUP,FILL,TASK_CREATE})put(p,RET);
        t=emu.newThread();var lib=t.getUseropLibrary();req(lib.getUserops().containsKey("setISAMode"),"missing setISAMode");
        t.getExecutor().execute(SleighProgramCompiler.compileProgram(lang,"task-create-init","sp = 0x9fc2ff00; ra = 0x00700101; a0 = 0x"+Long.toHexString(REC)+"; a1 = "+taskId+"; a2 = 0xff; a3 = 0x"+Long.toHexString(entryA3)+"; v0 = 0;",lib),lib);
        t.overrideContext(new RegisterValue(isa,BigInteger.ONE).assign(relp,new RegisterValue(relp,BigInteger.ONE)));t.overrideCounter(mem.getAddress(ENTRY));
        int steps=0;for(;steps<20000;steps++){
            long pc=t.getCounter().getOffset()&0xffffffffL,target=pc&~1L;if(pc==STOP)break;
            if(target==LOOKUP||target==FILL||target==TASK_CREATE){long x0=reg(a0),x1=reg(a1),x2=reg(a2),x3=reg(a3),result=0;
                if(target==LOOKUP){req(!lookup&&x0==(taskId&0xff),"unexpected task slot lookup");lookup=true;result=taskSlotUnsigned;calls.add(String.format("lookup(id=%d)->slot=%08x",x0,result));}
                else if(target==FILL){req(!fill,"duplicate stack fill");fill=true;calls.add(String.format("fill(a0=%08x,a1=%08x,a2=%08x,a3=%08x)",x0,x1,x2,x3));
                    req(x0==STACK_BASE&&x1==0x5a&&x3==(taskSlotUnsigned<8?0x3ffffL:entryA3),"unexpected stack fill dst/value/a3");put(x0,new byte[0]);byte[] filled=new byte[STACK_SIZE];Arrays.fill(filled,(byte)0x5a);put(x0,filled);}
                else {req(!create,"duplicate task create");create=true;byte[] r=read(x0,12);long e=Utils.bytesToLong(Arrays.copyOfRange(r,0,4),4,lang.isBigEndian())&0xffffffffL,arg=Utils.bytesToLong(Arrays.copyOfRange(r,4,8),4,lang.isBigEndian())&0xffffffffL,top=Utils.bytesToLong(Arrays.copyOfRange(r,8,12),4,lang.isBigEndian())&0xffffffffL;
                    req(e==0xbfc27735L&&arg==0x9fc21b08L&&top==STACK_TOP,String.format("task-create record differs: p=%08x {%08x,%08x,%08x} expected {%08x,%08x,%08x}",x0,e,arg,top,0xbfc27735L,0x9fc21b08L,STACK_TOP));req(x1==(taskId&0xff)&&x2==0xff,String.format("task-create explicit args mismatch got id=%08x flag=%08x",x1,x2));calls.add(String.format("task-create(rec=%08x,{%08x,%08x,%08x},id=%d,flag=%02x,a3-unspecified=%08x)",x0,e,arg,top,x1,x2,x3));}
                ret(result);continue;}
            try{t.stepInstruction();}catch(Exception ex){throw new Exception(String.format("fault at %08x mode=%d relp=%d: %s",pc,mode(isa),mode(relp),ex),ex);}
        }
        req((t.getCounter().getOffset()&0xffffffffL)==STOP,"task op did not return, pc="+Long.toHexString(t.getCounter().getOffset()));req(lookup&&fill&&create,"missing helper boundary");
        byte[] expectedTable=new byte[0x500];Arrays.fill(expectedTable,(byte)0xa5);
        if(taskSlotUnsigned<8){int record=(int)taskSlotUnsigned*8;storeLE(expectedTable,record,STACK_TOP&0x3ffffL,4);storeLE(expectedTable,record+4,STACK_SIZE,2);}
        int guardOffset=0x40+(taskId&0xff)*4;storeLE(expectedTable,guardOffset,(STACK_BASE+0xc0)&0x3ffffL,4);
        req(Arrays.equals(read(TASK_TABLE,expectedTable.length),expectedTable),"task/guard table changed outside expected slot and id-indexed word");
        byte[] stack=read(STACK_BASE,STACK_SIZE);for(byte b:stack)req((b&255)==0x5a,"synthetic fill did not cover declared stack");req(word(CANARY)==CANARY_VALUE,"synthetic fill crossed probe canary");
        long guardWord=word(TASK_TABLE+0x40L+(taskId&0xff)*4L);for(String c:calls)println("KERNEL TASK OP4A EDGE "+c);println(String.format("KERNEL TASK OP4A PCODE PASS steps=%d id=%02x table-slot=%08x stack=%08x+%x guard=%08x rom-effects=synthetic",steps,taskId&0xff,taskSlotUnsigned,STACK_BASE,STACK_SIZE,guardWord));
    }
}
