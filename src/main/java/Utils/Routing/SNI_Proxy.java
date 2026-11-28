package Utils.Routing;

import Utils.DNS.Resolvers.SmartResolver;
import Utils.Proxy.DomainsList;
import Utils.Proxy.SNI_Extractor;
import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;

import java.net.InetSocketAddress;

public class SNI_Proxy {
    private final EventLoopGroup Boss_Group;
    private final EventLoopGroup Worker_Group;

    private final Logger Logger = (Logger) LogManager.getLogger(this);

    public SNI_Proxy() {
        this.Boss_Group = new NioEventLoopGroup(1);
        this.Worker_Group = new NioEventLoopGroup();
    }

    public Channel StartHttpsProxy(int Port) throws InterruptedException {
        return StartProxy(Port, 443, true);
    }

    public Channel StartHttpProxy(int Port) throws InterruptedException {
        return StartProxy(Port, 80, false);
    }

    private Channel StartProxy(int Listen_Port, int Target_Port, boolean Is_Tls) throws InterruptedException {
        Logger.info("Starting Proxy | Port: " + Listen_Port + ", Target: " + Target_Port + ", IsTLS: " + Is_Tls);

        ServerBootstrap Server_Bootstrap = new ServerBootstrap();
        Server_Bootstrap.group(Boss_Group, Worker_Group)
                .channel(NioServerSocketChannel.class)
                .childOption(ChannelOption.AUTO_READ, false)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel Ch) {
                        Ch.pipeline().addLast(new SniFrontendHandler(Target_Port, Is_Tls));
                    }
                });

        Logger.info("Started Proxy!");

        return Server_Bootstrap.bind(Listen_Port).sync().channel();
    }

    public void Shutdown() {
        Boss_Group.shutdownGracefully();
        Worker_Group.shutdownGracefully();
    }

    private static class SniFrontendHandler extends ChannelInboundHandlerAdapter {
        private final int Target_Port;
        private final boolean Is_Tls;

        private Channel Outbound_Channel;
        private ByteBuf Initial_Buffer;
        private boolean Connecting = false;

        public SniFrontendHandler(int Target_Port, boolean Is_Tls) {
            this.Target_Port = Target_Port;
            this.Is_Tls = Is_Tls;
        }

        @Override
        public void channelActive(ChannelHandlerContext Ctx) {
            Ctx.read();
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
                return;
            }

            if (Initial_Buffer == null) {
                Initial_Buffer = Data;
            } else {
                ByteBuf Merged = Ctx.alloc().buffer(Initial_Buffer.readableBytes() + Data.readableBytes());
                Merged.writeBytes(Initial_Buffer);
                Merged.writeBytes(Data);
                Initial_Buffer.release();
                Data.release();
                Initial_Buffer = Merged;
            }

            if (Connecting) {
                return;
            }

            String Target_Host = Is_Tls ? SNI_Extractor.ExtractTlsSni(Initial_Buffer) : SNI_Extractor.ExtractHttpHost(Initial_Buffer);

            if (Target_Host == null) {
                if (Initial_Buffer.readableBytes() > 16384) {
                    CleanupAndClose(Ctx.channel());
                } else {
                    Ctx.read();
                }
                return;
            }

            if (!DomainsList.IsValidDomain(Target_Host)) {
                CleanupAndClose(Ctx.channel());
                return;
            }

            Connecting = true;
            ConnectToTarget(Ctx, Target_Host);
        }

        private void ConnectToTarget(ChannelHandlerContext Ctx, String Target_Host) {
            Channel Inbound_Channel = Ctx.channel();

            SmartResolver.ResolveRealIpv4Async(Target_Host).whenComplete((Target_Ip, Error) -> {
                if (Error != null || Target_Ip == null || !Inbound_Channel.isActive()) {
                    CleanupAndClose(Inbound_Channel);

                    return;
                }

                Bootstrap Client_Bootstrap = new Bootstrap();
                Client_Bootstrap.group(Inbound_Channel.eventLoop())
                        .channel(NioSocketChannel.class)
                        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 5000)
                        .option(ChannelOption.AUTO_READ, false)
                        .handler(new BackendHandler(Inbound_Channel));

                Client_Bootstrap.connect(new InetSocketAddress(Target_Ip, Target_Port))
                        .addListener((ChannelFutureListener) Future -> {
                            if (Future.isSuccess()) {
                                Outbound_Channel = Future.channel();
                                ByteBuf First_Packet = Initial_Buffer;
                                Initial_Buffer = null;

                                Outbound_Channel.writeAndFlush(First_Packet).addListener((ChannelFutureListener) Write_Future -> {
                                    if (Write_Future.isSuccess()) {
                                        Inbound_Channel.read();
                                        Outbound_Channel.read();
                                    } else {
                                        CleanupAndClose(Inbound_Channel);
                                    }
                                });
                            } else { CleanupAndClose(Inbound_Channel); }
                        });
            });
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
            if (Initial_Buffer != null) {
                Initial_Buffer.release();
                Initial_Buffer = null;
            }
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