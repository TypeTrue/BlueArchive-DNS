package Utils.Routing;

import Utils.DNS.Resolvers.SmartResolver;
import Utils.DNS.Utils.DNS_TCP_FrameDecoder;
import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;

import java.io.File;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.Base64;
import java.util.List;

public class DNS_Server {
    private final EventLoopGroup Boss_Group;
    private final EventLoopGroup Worker_Group;

    private final Logger Logger = (Logger) LogManager.getLogger(this);

    public DNS_Server() {
        this.Boss_Group = new NioEventLoopGroup(1);
        this.Worker_Group = new NioEventLoopGroup();
    }

    public static SslContext BuildSslContext(String Cert_Chain_Path, String Private_Key_Path) throws Exception {
        return SslContextBuilder.forServer(new File(Cert_Chain_Path), new File(Private_Key_Path)).build();
    }

    public Channel  StartUDPBootstrap(int Port) throws InterruptedException {
        Logger.info("Starting UDP Bootstrap!");

        Bootstrap Server_Bootstrap = new Bootstrap();
        Server_Bootstrap.group(Worker_Group)
                .channel(NioDatagramChannel.class)
                .option(ChannelOption.SO_BROADCAST, true)
                .handler(new SimpleChannelInboundHandler<DatagramPacket>() {
                    @Override
                    protected void channelRead0(ChannelHandlerContext Ctx, DatagramPacket Packet) {
                        ByteBuf Content = Packet.content();
                        byte[] Query_Bytes = new byte[Content.readableBytes()];
                        Content.readBytes(Query_Bytes);

                        InetSocketAddress Sender = Packet.sender();

                        SmartResolver.ResolveAsync(Query_Bytes).thenAccept(Response_Bytes -> {
                            if (Response_Bytes != null && Response_Bytes.length > 0) {
                                ByteBuf Out_Buf = Unpooled.wrappedBuffer(Response_Bytes);
                                Ctx.writeAndFlush(new DatagramPacket(Out_Buf, Sender));
                            }
                        });
                    }
                });

        Logger.info("Started UDP Bootstrap!");

        return Server_Bootstrap.bind(Port).sync().channel();
    }

    public Channel StartDNS(int Port, SslContext Ssl_Ctx) throws InterruptedException {
        Logger.info("Starting DNS!");

        ServerBootstrap Server_Bootstrap = new ServerBootstrap();
        Server_Bootstrap.group(Boss_Group, Worker_Group)
                .channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel Ch) {
                        ChannelPipeline Pipeline = Ch.pipeline();
                        if (Ssl_Ctx != null) {
                            Pipeline.addLast(Ssl_Ctx.newHandler(Ch.alloc()));
                        }
                        Pipeline.addLast(new DNS_TCP_FrameDecoder());
                        Pipeline.addLast(new SimpleChannelInboundHandler<byte[]>() {
                            @Override
                            protected void channelRead0(ChannelHandlerContext Ctx, byte[] Query_Bytes) {
                                SmartResolver.ResolveAsync(Query_Bytes).thenAccept(Response_Bytes -> {
                                    if (Response_Bytes != null && Response_Bytes.length > 0) {
                                        ByteBuf Out_Buf = Ctx.alloc().buffer(2 + Response_Bytes.length);
                                        Out_Buf.writeShort(Response_Bytes.length);
                                        Out_Buf.writeBytes(Response_Bytes);
                                        Ctx.writeAndFlush(Out_Buf);
                                    }
                                });
                            }
                        });
                    }
                });

        Logger.info("Started DNS!");

        return Server_Bootstrap.bind(Port).sync().channel();
    }

        public Channel StartDOH(int Port, SslContext Ssl_Ctx) throws InterruptedException {
        Logger.info("Starting DOH!");

        ServerBootstrap Server_Bootstrap = new ServerBootstrap();
        Server_Bootstrap.group(Boss_Group, Worker_Group)
                .channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel Ch) {
                        ChannelPipeline Pipeline = Ch.pipeline();
                        if (Ssl_Ctx != null) {
                            Pipeline.addLast(Ssl_Ctx.newHandler(Ch.alloc()));
                        }
                        Pipeline.addLast(new HttpServerCodec());
                        Pipeline.addLast(new HttpObjectAggregator(65536));
                        Pipeline.addLast(new DohRequestHandler());
                    }
                });

            Logger.info("Started DOH!");

        return Server_Bootstrap.bind(Port).sync().channel();
    }

    public void Shutdown() {
        Boss_Group.shutdownGracefully();
        Worker_Group.shutdownGracefully();
    }

    private static class DohRequestHandler extends SimpleChannelInboundHandler<FullHttpRequest> {
        @Override
        protected void channelRead0(ChannelHandlerContext Ctx, FullHttpRequest Request) {
            boolean Keep_Alive = HttpUtil.isKeepAlive(Request);

            if (!Request.decoderResult().isSuccess()) {
                SendEmptyResponse(Ctx, HttpResponseStatus.BAD_REQUEST, false);
                return;
            }

            URI Parsed_Uri = URI.create(Request.uri());
            String Path = Parsed_Uri.getPath();
            if (!"/dns-query".equals(Path) && !"/".equals(Path)) {
                SendEmptyResponse(Ctx, HttpResponseStatus.NOT_FOUND, Keep_Alive);
                return;
            }

            if (HttpMethod.GET.equals(Request.method())) {
                QueryStringDecoder Decoder = new QueryStringDecoder(Parsed_Uri);
                if (!Decoder.parameters().containsKey("dns")) {
                    SendTextResponse(Ctx, HttpResponseStatus.OK, "OK", Keep_Alive);
                    return;
                }
            }

            byte[] Query_Bytes = ExtractQueryBytes(Request, Parsed_Uri);
            if (Query_Bytes == null || Query_Bytes.length == 0) {
                SendEmptyResponse(Ctx, HttpResponseStatus.BAD_REQUEST, Keep_Alive);
                return;
            }

            SmartResolver.ResolveAsync(Query_Bytes).thenAccept(Response_Bytes -> {
                if (Response_Bytes == null || Response_Bytes.length == 0) {
                    SendEmptyResponse(Ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR, Keep_Alive);
                    return;
                }

                FullHttpResponse Response = new DefaultFullHttpResponse(
                        HttpVersion.HTTP_1_1,
                        HttpResponseStatus.OK,
                        Unpooled.wrappedBuffer(Response_Bytes)
                );

                Response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/dns-message");
                Response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, Response_Bytes.length);
                Response.headers().set(HttpHeaderNames.CACHE_CONTROL, "max-age=60");

                if (Keep_Alive) {
                    Response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.KEEP_ALIVE);
                    Ctx.writeAndFlush(Response);
                } else {
                    Ctx.writeAndFlush(Response).addListener(ChannelFutureListener.CLOSE);
                }
            });
        }

        private byte[] ExtractQueryBytes(FullHttpRequest Request, URI Parsed_Uri) {
            HttpMethod Method = Request.method();

            if (HttpMethod.POST.equals(Method)) {
                String Content_Type = Request.headers().get(HttpHeaderNames.CONTENT_TYPE);
                if (Content_Type == null || !Content_Type.toLowerCase().startsWith("application/dns-message")) {
                    return null;
                }
                ByteBuf Content = Request.content();
                byte[] Bytes = new byte[Content.readableBytes()];
                Content.readBytes(Bytes);
                return Bytes;
            }

            if (HttpMethod.GET.equals(Method)) {
                QueryStringDecoder Decoder = new QueryStringDecoder(Parsed_Uri);
                List<String> Dns_Params = Decoder.parameters().get("dns");
                if (Dns_Params == null || Dns_Params.isEmpty()) {
                    return null;
                }
                try {
                    return Base64.getUrlDecoder().decode(Dns_Params.getFirst());
                } catch (IllegalArgumentException e) {
                    return null;
                }
            }

            return null;
        }

        private void SendTextResponse(ChannelHandlerContext Ctx, HttpResponseStatus Status, String Text, boolean Keep_Alive) {
            byte[] Body = Text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            FullHttpResponse Response = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1,
                    Status,
                    Unpooled.wrappedBuffer(Body)
            );
            Response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=UTF-8");
            Response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, Body.length);

            if (Keep_Alive) {
                Response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.KEEP_ALIVE);
                Ctx.writeAndFlush(Response);
            } else {
                Ctx.writeAndFlush(Response).addListener(ChannelFutureListener.CLOSE);
            }
        }

        private void SendEmptyResponse(ChannelHandlerContext Ctx, HttpResponseStatus Status, boolean Keep_Alive) {
            FullHttpResponse Response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, Status);
            Response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, 0);

            if (Keep_Alive) {
                Response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.KEEP_ALIVE);
                Ctx.writeAndFlush(Response);
            } else {
                Ctx.writeAndFlush(Response).addListener(ChannelFutureListener.CLOSE);
            }
        }
    }
}