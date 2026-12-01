import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/** Execute the real music.ap mode-4 advance branch without rewriting AP literals. */
public class RunAsrcMode4DynamicProbe extends GhidraScript {
    private static final long ENTRY=0x40494e94L, STOP=0x700300L;
    private static final long RAM=0x9fc14000L, RAM_SIZE=0x4000L;
    private static final long EXCEPTION_GET=0xbfc164dcL, ADVANCE=0x405151a0L;
    private static final long END_NOTICE=0x40394eb4L, END_UI=0xbfc16408L;
    private static final long LIBC_TRAP=0xbfc16402L;
    private static final long VFS_TRAP=0xbfc16bb6L;
    private static final long TRACK_STATE_HELPER=0x7815b438L;
    private static final long TRACK_QUERY_HELPER=0x7831b3dcL;
    private static final long TIME_RENDER_HELPER=0x71952500L;
    private static final long TRACK_DURATION_HELPER=0x7831b464L;
    private Address addr(long x){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x);}
    private void bytes(EmulatorHelper e,long a,byte[] b)throws Exception{e.writeMemory(addr(a),b);}
    private void word(EmulatorHelper e,long a,long v)throws Exception{bytes(e,a,new byte[]{(byte)v,(byte)(v>>>8),(byte)(v>>>16),(byte)(v>>>24)});}
    private void one(EmulatorHelper e,long a,int v)throws Exception{bytes(e,a,new byte[]{(byte)v});}
    private long reg(EmulatorHelper e,String n)throws Exception{return e.readRegister(n).longValue()&0xffffffffL;}
    private long readWord(EmulatorHelper e,long a)throws Exception{byte[] b=e.readMemory(addr(a),4);return (b[0]&255L)|((b[1]&255L)<<8)|((b[2]&255L)<<16)|((b[3]&255L)<<24);}
    private void require(boolean ok,String message)throws Exception{if(!ok)throw new Exception(message);}
    private void returnFromMips16(EmulatorHelper e)throws Exception{long ra=reg(e,"ra");require((ra&1L)==1L,String.format("caller return address is not MIPS16-tagged: %08x",ra));e.writeRegister("pc",ra&~1L);}

    private List<Long> runCase(String label,int mode,int progress,int currentIndex,List<Long> expectedAdvances,int expectedIndex,boolean expectEnd,boolean executeAdvance)throws Exception{
        EmulatorHelper e=new EmulatorHelper(currentProgram); List<Long> advances=new ArrayList<>();
        List<Long> endNotices=new ArrayList<>(); List<String> messageCalls=new ArrayList<>(); List<String> helperCalls=new ArrayList<>(); List<String> libcCalls=new ArrayList<>(); List<String> vfsCalls=new ArrayList<>(); int[] endUiCalls={0};
        try{
            // Clear only the synthetic runtime state. AP literals remain untouched.
            bytes(e,RAM,new byte[(int)RAM_SIZE]);
            one(e,0x9fc1a1d2L,0);                  // explicit UI event state read by FUN_40495160
            one(e,0x9fc15719L,mode);               // playback mode byte
            word(e,0x9fc15730L,0);                 // current item sentinel
            one(e,0x9fc15738L,currentIndex);       // active item index (word-slot + 2)
            one(e,0x9fc15739L,3);                  // item count
            word(e,0x9fc15420L,progress);          // elapsed/advance value
            word(e,0x9fc1541cL,10);                 // mode threshold
            one(e,0x9fc15428L,0);                   // no pending switch
            one(e,0x9fc156ceL,0);                   // no reverse event
            one(e,0x9fc1571aL,0);                   // no special repeat state

            // The handler and captured callback pointers are MIPS16. Their odd
            // pointer tags and AP contexts are asserted before this run.
            e.registerCallOtherCallback("setISAMode",new BreakCallBack(){@Override public boolean pcodeCallback(PcodeOpRaw op){return true;}});
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"),BigInteger.ONE);
            e.writeRegister("sp",RAM+0x3f00); e.writeRegister("ra",STOP|1L); e.writeRegister("s1",0);
            e.writeRegister("a0",0);e.writeRegister("a1",0);e.writeRegister("a2",0);e.writeRegister("a3",0);
            e.writeRegister("pc",ENTRY);
            boolean returned=false;
            for(int step=0;step<30000;step++){
                long pc=reg(e,"pc"),base=pc&~1L;
                if(base==STOP){returned=true;break;}
                if(base==EXCEPTION_GET){
                    long out=reg(e,"a0"); word(e,out,100); // stable current-time sample
                    e.writeRegister("v0",0);returnFromMips16(e);continue;
                }
                if(base==ADVANCE){
                    advances.add(reg(e,"a0"));
                    if(!executeAdvance){e.writeRegister("v0",0);returnFromMips16(e);continue;}
                    println(String.format("ASRC ADVANCE CALLBACK ENTER label=%s arg0=0x%08x",label,reg(e,"a0")));
                }
                if(base==END_NOTICE){
                    if(!executeAdvance){endNotices.add(reg(e,"a0"));e.writeRegister("v0",0);returnFromMips16(e);continue;}
                }
                if(base==END_UI){
                    endUiCalls[0]++;
                    long a0=reg(e,"a0"),a1=reg(e,"a1"),a2=reg(e,"a2"),a3=reg(e,"a3");
                    int payloadByte=-1;
                    if(a0>=RAM && a0<RAM+RAM_SIZE) payloadByte=oneValue(e,a0);
                    messageCalls.add(String.format("args=%08x,%08x,%08x,%08x payload0=%02x",a0,a1,a2,a3,payloadByte));
                    e.writeRegister("v0",0);returnFromMips16(e);continue;
                }
                if(base==VFS_TRAP){
                    vfsCalls.add(String.format("slot=%02x args=%08x,%08x,%08x,%08x",
                        reg(e,"v1"),reg(e,"a0"),reg(e,"a1"),reg(e,"a2"),reg(e,"a3")));
                    e.writeRegister("v0",0);returnFromMips16(e);continue;
                }
                if(base==LIBC_TRAP){
                    long slot=reg(e,"v1"),destination=reg(e,"a0"),sourceOrValue=reg(e,"a1"),length=reg(e,"a2"),operation=reg(e,"a3");
                    require(slot==0x10,"unexpected syscall slot at libc boundary: "+Long.toHexString(slot));
                    require(length<=0x10000,"libc operation exceeds probe safety bound: "+Long.toHexString(length));
                    if(operation==0){
                        byte[] copied=e.readMemory(addr(sourceOrValue),(int)length);
                        e.writeMemory(addr(destination),copied);
                    } else if(operation==1){
                        byte[] filled=new byte[(int)length];
                        java.util.Arrays.fill(filled,(byte)sourceOrValue);
                        e.writeMemory(addr(destination),filled);
                    } else {
                        throw new Exception(String.format("unsupported synthetic libc operation: slot=%02x op=%08x",slot,operation));
                    }
                    libcCalls.add(String.format("op=%02x dst=%08x src_or_value=%08x len=%08x",operation,destination,sourceOrValue,length));
                    e.writeRegister("v0",0);returnFromMips16(e);continue;
                }
                if(base==TRACK_STATE_HELPER || base==TRACK_QUERY_HELPER || base==TIME_RENDER_HELPER || base==TRACK_DURATION_HELPER){
                    long result=base==TRACK_QUERY_HELPER ? 1 : 0;
                    helperCalls.add(String.format("external=%08x args=%08x,%08x,%08x,%08x result=%08x-synthetic",
                        base,reg(e,"a0"),reg(e,"a1"),reg(e,"a2"),reg(e,"a3"),result));
                    e.writeRegister("v0",result);returnFromMips16(e);continue;
                }
                if(base>=0x70000000L && base<0x80000000L){
                    throw new Exception(String.format("unmapped indirect target pc=%08x ra=%08x s0=%08x t9=%08x args=%08x,%08x,%08x,%08x libc=%s",
                        base,reg(e,"ra"),reg(e,"s0"),reg(e,"t9"),reg(e,"a0"),reg(e,"a1"),reg(e,"a2"),reg(e,"a3"),libcCalls));
                }
                if(!e.step(monitor))throw new Exception(String.format("mode=%d progress=%d stopped at %08x: %s",mode,progress,pc,e.getLastError()));
            }
            require(returned,"mode="+mode+" did not return");
            int actualIndex=oneValue(e,0x9fc15738L)&255;
            println(String.format("ASRC MODE CASE mode=%d progress=%d start-index=%d end-index=%d advance-args=%s end-notice-args=%s end-ui-calls=%d",mode,progress,currentIndex,actualIndex,advances,endNotices,endUiCalls[0]));
            require(advances.equals(expectedAdvances),label+" advance args="+advances+" expected="+expectedAdvances);
            require(actualIndex==expectedIndex,label+" final index="+actualIndex+" expected="+expectedIndex);
            if(!executeAdvance){
                require(expectEnd ? endNotices.size()==1 && endUiCalls[0]==1 : endNotices.isEmpty() && endUiCalls[0]==0,label+" unexpected end callbacks: notice="+endNotices+" ui="+endUiCalls[0]);
            } else {
                require(advances.size()==1,"executed advance callback was not entered exactly once");
                require(endUiCalls[0]==1,"executed advance callback did not issue exactly one resident message call");
                require(messageCalls.equals(List.of("args=9fc17e20,00000000,00000304,00000001 payload0=44")),
                    "executed callback message differs: "+messageCalls);
                require(helperCalls.equals(List.of(
                    "external=7815b438 args=9fc15588,00000000,00000000,00000000 result=00000000-synthetic",
                    "external=7831b3dc args=9fc17e54,9fc15739,00000000,00000000 result=00000001-synthetic",
                    "external=71952500 args=00000000,00000001,9fc17e80,00000001 result=00000000-synthetic",
                    "external=7831b464 args=00000000,00000000,9fc17e80,00000001 result=00000000-synthetic"
                )),"unresolved callback-helper sequence changed: "+helperCalls);
                require(libcCalls.equals(List.of(
                    "op=01 dst=9fc1546c src_or_value=00000000 len=0000005c",
                    "op=01 dst=9fc154c8 src_or_value=00000000 len=00000034",
                    "op=01 dst=9fc154fc src_or_value=00000000 len=00000034"
                )),"callback libc memset sequence changed: "+libcCalls);
                require(vfsCalls.isEmpty(),"unexpected synthetic VFS calls: "+vfsCalls);
                long updatedStateFlags=readWord(e,0x9fc15418L);
                long updatedCallbackFlags=readWord(e,0x9fc15580L);
                require((updatedStateFlags&0x4000L)!=0,"advance callback did not set the 0x4000 message flag");
                require((updatedCallbackFlags&0x0cecL)==0x0cecL,"advance callback did not set expected callback flag bits");
                println("ASRC ADVANCE CALLBACK RESULT state-flags="+Long.toHexString(updatedStateFlags)+" callback-flags="+Long.toHexString(updatedCallbackFlags)+" messages="+messageCalls+" external="+helperCalls+" libc="+libcCalls+" vfs="+vfsCalls+" end-ui-calls="+endUiCalls[0]);
            }
            verifyEmulatedLiteralPool(e);
            return advances;
        }finally{e.dispose();}
    }
    private int oneValue(EmulatorHelper e,long a)throws Exception{return e.readMemory(addr(a),1)[0]&255;}
    private void verifyLiteralPool()throws Exception{
        long[] addresses={0x40495120L,0x40495124L,0x40495128L,0x4049512cL,0x40495130L,0x40495134L,0x40495138L,0x4049513cL,0x40495140L,0x40495144L,0x40495148L,0x4049514cL,0x40495150L,0x40495154L,0x40495158L,0x4049515cL};
        long[] expected={0x9fc15718L,0x9fc156ccL,0xbfc164ddL,0x9fc15428L,0x9fc15730L,0x9fc15420L,0x9fc1541cL,0x9fc1542cL,0x40194c01L,0x40194d31L,0x40494c8dL,0x405151a1L,0x9fc15418L,0x40394eb5L,0xbfc16409L,0x9fc15580L};
        Memory m=currentProgram.getMemory();byte[] b=new byte[4];
        for(int i=0;i<addresses.length;i++){m.getBytes(addr(addresses[i]),b);long value=(b[0]&255L)|((b[1]&255L)<<8)|((b[2]&255L)<<16)|((b[3]&255L)<<24);require(value==expected[i],String.format("literal changed at %08x: %08x",addresses[i],value));}
    }
    private void verifyEmulatedLiteralPool(EmulatorHelper e)throws Exception{
        long[] addresses={0x40495120L,0x40495124L,0x40495128L,0x4049512cL,0x40495130L,0x40495134L,0x40495138L,0x4049513cL,0x40495140L,0x40495144L,0x40495148L,0x4049514cL,0x40495150L,0x40495154L,0x40495158L,0x4049515cL};
        long[] expected={0x9fc15718L,0x9fc156ccL,0xbfc164ddL,0x9fc15428L,0x9fc15730L,0x9fc15420L,0x9fc1541cL,0x9fc1542cL,0x40194c01L,0x40194d31L,0x40494c8dL,0x405151a1L,0x9fc15418L,0x40394eb5L,0xbfc16409L,0x9fc15580L};
        for(int i=0;i<addresses.length;i++) require(readWord(e,addresses[i])==expected[i],String.format("emulated literal changed at %08x",addresses[i]));
    }
    private void verifyMips16Callbacks()throws Exception{
        long[] pointers={0xbfc164ddL,0x40194c01L,0x40194d31L,0x40494c8dL,0x405151a1L,0x40394eb5L,0xbfc16409L};
        for(long pointer:pointers) require((pointer&1L)==1L,String.format("callback is not MIPS16-tagged: %08x",pointer));
        Register isa=currentProgram.getRegister("ISA_MODE");
        for(long entry:new long[]{ENTRY,0x40494db0L,0x40495160L}){
            BigInteger mode=currentProgram.getProgramContext().getValue(isa,addr(entry),false);
            require(mode!=null && BigInteger.ONE.equals(mode),String.format("expected MIPS16 context at %08x, got %s",entry,mode));
        }
    }
    @Override public void run()throws Exception{
        Memory m=currentProgram.getMemory();
        MemoryBlock ram=m.getBlock(addr(RAM));
        if(ram==null) ram=m.createInitializedBlock("asrc_mode4_runtime_ram",addr(RAM),new ByteArrayInputStream(new byte[(int)RAM_SIZE]),RAM_SIZE,monitor,false);
        else require(ram.getStart().equals(addr(RAM)) && ram.getSize()==RAM_SIZE && "asrc_mode4_runtime_ram".equals(ram.getName()),"refusing unexpected block at synthetic RAM base: "+ram.getName()+" "+ram.getStart()+".."+ram.getEnd());
        ram.setRead(true);ram.setWrite(true);ram.setExecute(true);
        MemoryBlock eventRam=m.getBlock(addr(0x9fc1a000L));
        if(eventRam==null) eventRam=m.createInitializedBlock("asrc_mode4_runtime_state",addr(0x9fc1a000L),new ByteArrayInputStream(new byte[0x2000]),0x2000,monitor,false);
        else require(eventRam.getStart().equals(addr(0x9fc1a000L)) && eventRam.getSize()==0x2000 && "asrc_mode4_runtime_state".equals(eventRam.getName()),"refusing unexpected block at event RAM base: "+eventRam.getName()+" "+eventRam.getStart()+".."+eventRam.getEnd());
        eventRam.setRead(true);eventRam.setWrite(true);eventRam.setExecute(true);
        verifyLiteralPool();
        verifyMips16Callbacks();
        boolean stock=false;
        boolean executeAdvance=false;
        for(String arg:getScriptArgs()){
            if("stock".equals(arg)) stock=true;
            else if("execute-advance".equals(arg)) executeAdvance=true;
            else throw new Exception("unknown argument: "+arg);
        }
        if(executeAdvance){
            require(!stock,"execute-advance is community-only");
            runCase("mode4-community-execute-callback",4,20,2,List.of(0L),0,false,true);
            verifyLiteralPool();
            println("ASRC MODE4 EXECUTE-ADVANCE PASS; AP literals untouched; resident/UI message boundary stubbed");
            return;
        }
        List<Long> m2=runCase("mode2",2,20,2,List.of(0L),0,false,false);
        List<Long> m4=stock
            ? runCase("mode4-stock-end",4,20,2,List.of(),3,true,false)
            : runCase("mode4-community-end",4,20,2,List.of(0L),0,false,false);
        List<Long> below=runCase("mode4-below-threshold",4,9,2,List.of(),2,false,false);
        List<Long> at=stock
            ? runCase("mode4-at-threshold-stock",4,10,2,List.of(),3,true,false)
            : runCase("mode4-at-threshold-community",4,10,2,List.of(0L),0,false,false);
        List<Long> above=stock
            ? runCase("mode4-above-threshold-stock",4,11,2,List.of(),3,true,false)
            : runCase("mode4-above-threshold-community",4,11,2,List.of(0L),0,false,false);
        require(below.isEmpty(),"mode 4 advanced below threshold");
        require(stock ? at.isEmpty() && above.isEmpty() : at.equals(List.of(0L)) && above.equals(List.of(0L)),"threshold boundary mismatch");
        if(stock) require(m4.isEmpty(),"stock mode4 unexpectedly used community wrap path");
        else require(m2.equals(m4),"community mode4 does not match the mode2 end-wrap path");
        verifyLiteralPool();
        println("ASRC MODE4 DYNAMIC PASS actual-music.ap code; callback literals verified before-and-after; resident/UI boundary stubbed; stock="+stock);
    }
}
