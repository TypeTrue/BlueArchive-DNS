package Utils.Routing;

import Utils.DNS.Resolvers.SmartResolver;
import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.epoll.Epoll;
import io.netty.channel.epoll.EpollEventLoopGroup;
import io.netty.channel.epoll.EpollServerSocketChannel;
import io.netty.channel.epoll.EpollSocketChannel;
import io.netty.channel.socket.SocketChannel;
import io.netty.util.ReferenceCountUtil;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.InetSocketAddress;

public class Epoll_Proxy {
    private static final int SOL_IP = 0;
    private static final int SO_ORIGINAL_DST = 80;
    private static MethodHandle GETSOCKOPT;

    private static synchronized MethodHandle GetSockOptHandle() {
        if (GETSOCKOPT == null) {
            Linker Native_Linker = Linker.nativeLinker();
            SymbolLookup Std_Lib = Native_Linker.defaultLookup();
            MemorySegment Func_Addr = Std_Lib.find("getsockopt")
                    .orElseThrow(() -> new UnsupportedOperationException("getsockopt not found (Linux required)"));
            GETSOCKOPT = Native_Linker.downcallHandle(
                    Func_Addr,
                    FunctionDescriptor.of(
                            ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT, // fd
                            ValueLayout.JAVA_INT, // level
                            ValueLayout.JAVA_INT, // optname
                            ValueLayout.ADDRESS,  // optval
                            ValueLayout.ADDRESS   // optlen
                    )
            );
        }
        return GETSOCKOPT;
    }

    private final EventLoopGroup Boss_Group;
    private final EventLoopGroup Worker_Group;

    private final Logger Logger = (Logger) LogManager.getLogger(this);

    public Epoll_Proxy() {
        if (Epoll.isAvailable()) {
            GetSockOptHandle();
            this.Boss_Group = new EpollEventLoopGroup(1);
            this.Worker_Group = new EpollEventLoopGroup();
        } else {
            this.Boss_Group = null;
            this.Worker_Group = null;
        }
    }

    public Channel StartTransparentProxy(int Listen_Port, String Target_Host) throws InterruptedException {
        Logger.info("Starting Epoll Proxy | Port: " + Listen_Port + ", Target: " + Target_Host);

        if (Boss_Group == null) {
            Logger.warn("Epoll is not available on this OS, skipping Transparent Proxy");

            return null;
        }

        ServerBootstrap Server_Bootstrap = new ServerBootstrap();
        Server_Bootstrap.group(Boss_Group, Worker_Group)
                .channel(EpollServerSocketChannel.class)
                .childOption(ChannelOption.AUTO_READ, false)
                .childOption(ChannelOption.TCP_NODELAY, true)
                .childOption(ChannelOption.SO_KEEPALIVE, true)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel Ch) {
                        Ch.pipeline().addLast(new TransparentFrontendHandler(Target_Host, Logger));
                    }
                });

        Logger.info("Started Epoll Proxy!");

        return Server_Bootstrap.bind(Listen_Port).sync().channel();
    }

    public void Shutdown() {
        if (Boss_Group != null) Boss_Group.shutdownGracefully();
        if (Worker_Group != null) Worker_Group.shutdownGracefully();
    }

    private static int GetOriginalDstPort(int Fd) throws Throwable {
        try (Arena Temp_Arena = Arena.ofConfined()) {
            MemorySegment Sock_Addr = Temp_Arena.allocate(16);
            MemorySegment Opt_Len = Temp_Arena.allocateFrom(ValueLayout.JAVA_INT, 16);

            int Res = (int) GetSockOptHandle().invokeExact(Fd, SOL_IP, SO_ORIGINAL_DST, Sock_Addr, Opt_Len);
            if (Res != 0) {
                return -1;
            }

            short Port_Be = Sock_Addr.get(ValueLayout.JAVA_SHORT_UNALIGNED, 2);
            return Short.toUnsignedInt(Short.reverseBytes(Port_Be));
        }
    }

    private static class TransparentFrontendHandler extends ChannelInboundHandlerAdapter {
        private final String Target_Host;
        private final Logger Logger;

        private Channel Outbound_Channel;

        public TransparentFrontendHandler(String Target_Host, Logger Logger) {
            this.Target_Host = Target_Host;
            this.Logger = Logger;
        }

        @Override
        public void channelActive(ChannelHandlerContext Ctx) {
            EpollSocketChannel Inbound_Channel = (EpollSocketChannel) Ctx.channel();

            int Target_Port;
            try {
                Target_Port = GetOriginalDstPort(Inbound_Channel.fd().intValue());
            } catch (Throwable E) {
                Logger.error("Failed to get SO_ORIGINAL_DST: " + E.getMessage());
                CleanupAndClose(Inbound_Channel);
                return;
            }

            if (Target_Port <= 0) {
                CleanupAndClose(Inbound_Channel);
                return;
            }

            ConnectToTarget(Inbound_Channel, Target_Port);
        }

        private void ConnectToTarget(EpollSocketChannel Inbound_Channel, int Target_Port) {
            SmartResolver.ResolveRealIpv4Async(Target_Host).whenComplete((Target_Ip, Error) -> {
                if (Error != null || Target_Ip == null || !Inbound_Channel.isActive()) {
                    CleanupAndClose(Inbound_Channel);
                    return;
                }

                Bootstrap Client_Bootstrap = new Bootstrap();
                Client_Bootstrap.group(Inbound_Channel.eventLoop())
                        .channel(EpollSocketChannel.class)
                        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 5000)
                        .option(ChannelOption.AUTO_READ, false)
                        .option(ChannelOption.TCP_NODELAY, true)
                        .option(ChannelOption.SO_KEEPALIVE, true)
                        .handler(new BackendHandler(Inbound_Channel));

                Client_Bootstrap.connect(new InetSocketAddress(Target_Ip, Target_Port))
                        .addListener((ChannelFutureListener) Future -> {
                            if (Future.isSuccess()) {
                                Outbound_Channel = Future.channel();
                                Inbound_Channel.read();
                                Outbound_Channel.read();
                            } else {
                                CleanupAndClose(Inbound_Channel);
                            }
                        });
            });
        }

        @Override
        public void channelRead(ChannelHandlerContext Ctx, Object Msg) {
            ByteBuf Data = (ByteBuf) Msg;

            if (Outbound_Channel != null && Outbound_Channel.isActive()) {
                Outbound_Channel.writeAndFlush(Data).addListener((ChannelFutureListener) Future -> {
                    if (Future.isSuccess()) {
                        Ctx.channel().read();
                    } else {
                        Future.channel().close();
                    }
                });
            } else {
                ReferenceCountUtil.release(Data);
            }
        }

        @Override
        public void channelInactive(ChannelHandlerContext Ctx) {
            CleanupAndClose(Ctx.channel());
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext Ctx, Throwable Cause) {
            CleanupAndClose(Ctx.channel());
        }

        private void CleanupAndClose(Channel Inbound_Channel) {
            if (Outbound_Channel != null && Outbound_Channel.isActive()) {
                Outbound_Channel.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener(ChannelFutureListener.CLOSE);
            }
            if (Inbound_Channel != null && Inbound_Channel.isActive()) {
                Inbound_Channel.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener(ChannelFutureListener.CLOSE);
            }
        }
    }

    private static class BackendHandler extends ChannelInboundHandlerAdapter {
        private final Channel Inbound_Channel;

        public BackendHandler(Channel Inbound_Channel) {
            this.Inbound_Channel = Inbound_Channel;
        }

        @Override
        public void channelActive(ChannelHandlerContext Ctx) {
            Ctx.read();
        }

        @Override
        public void channelRead(ChannelHandlerContext Ctx, Object Msg) {
            Inbound_Channel.writeAndFlush(Msg).addListener((ChannelFutureListener) Future -> {
                if (Future.isSuccess()) {
                    Ctx.channel().read();
                } else {
                    Future.channel().close();
                }
            });
        }

        @Override
        public void channelInactive(ChannelHandlerContext Ctx) {
            if (Inbound_Channel.isActive()) {
                Inbound_Channel.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener(ChannelFutureListener.CLOSE);
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext Ctx, Throwable Cause) {
            Ctx.close();
        }
    }
}