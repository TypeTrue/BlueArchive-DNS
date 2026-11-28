package Utils.DNS.Utils;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;

import java.util.List;

public class DNS_TCP_FrameDecoder extends io.netty.handler.codec.ByteToMessageDecoder {
    @Override
    protected void decode(ChannelHandlerContext Ctx, ByteBuf In, List<Object> Out) {
        if (In.readableBytes() < 2) {
            return;
        }

        In.markReaderIndex();
        int Frame_Length = In.readUnsignedShort();

        if (In.readableBytes() < Frame_Length) {
            In.resetReaderIndex();
            return;
        }

        byte[] Query_Bytes = new byte[Frame_Length];
        In.readBytes(Query_Bytes);
        Out.add(Query_Bytes);
    }
}
