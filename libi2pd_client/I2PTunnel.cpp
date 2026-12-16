/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#include <algorithm>
#include <cassert>
#include <boost/algorithm/string.hpp>
#include "Base.h"
#include "Log.h"
#include "Destination.h"
#include "ClientContext.h"
#include "I2PTunnel.h"
#include "util.h"

namespace i2p
{
namespace client
{

	/** set standard socket options */
	static void I2PTunnelSetSocketOptions (std::shared_ptr<boost::asio::ip::tcp::socket> socket)
	{
		if (socket && socket->is_open())
		{
			boost::asio::socket_base::receive_buffer_size option(I2P_TUNNEL_CONNECTION_BUFFER_SIZE);
			socket->set_option(option);
		}
	}

	I2PTunnelConnection::I2PTunnelConnection (std::shared_ptr<I2PService> owner, std::shared_ptr<boost::asio::ip::tcp::socket> socket,
		std::shared_ptr<const i2p::data::LeaseSet> leaseSet, uint16_t port):
		I2PServiceHandler(owner), m_Socket (socket), m_IsReceiving (false)
	{
		auto service = GetOwner ();
		if (service)
			m_Stream = service->GetLocalDestination ()->CreateStream (leaseSet, port);
	}

	I2PTunnelConnection::I2PTunnelConnection (std::shared_ptr<I2PService> owner,
		std::shared_ptr<boost::asio::ip::tcp::socket> socket, std::shared_ptr<i2p::stream::Stream> stream):
		I2PServiceHandler(owner), m_Socket (socket), m_Stream (stream), m_IsReceiving (false)
	{
	}

	I2PTunnelConnection::I2PTunnelConnection (std::shared_ptr<I2PService> owner, std::shared_ptr<i2p::stream::Stream> stream,
		const boost::asio::ip::tcp::endpoint& target,std::shared_ptr<boost::asio::ssl::context> sslCtx):
		I2PServiceHandler(owner), m_Stream (stream), m_RemoteEndpoint (target), m_IsReceiving (false)
	{
		m_Socket = std::make_shared<boost::asio::ip::tcp::socket> (owner->GetService ());
		if (sslCtx)
			m_SSL = std::make_shared<boost::asio::ssl::stream<boost::asio::ip::tcp::socket&> > (*m_Socket, *sslCtx);
	}

	I2PTunnelConnection::~I2PTunnelConnection ()
	{
	}

	void I2PTunnelConnection::I2PConnect (const uint8_t * msg, size_t len)
	{
		if (m_Stream && m_Socket && m_Socket->is_open ())
		{
			if (msg)
				m_Stream->Send (msg, len); // connect and send
			else
			{
				len = 0;
				if (!m_SSL)
				{
					// check if something available
					boost::system::error_code ec;
					len = m_Socket->available (ec);
					if (!ec && len > 0)
					{
						if (len > i2p::stream::STREAMING_MTU_RATCHETS/2) len = i2p::stream::STREAMING_MTU_RATCHETS/2;
						len = boost::asio::read (*m_Socket, boost::asio::buffer (m_Buffer, len), boost::asio::transfer_all (), ec);
						if (ec) len = 0;
					}
					else
						len = 0;
				}
				m_Stream->Send (m_Buffer, len); // connect and send if available
			}
			StreamReceive ();
			Receive ();
		}
		else
			Terminate ();
	}

	boost::asio::ip::address GetLoopbackAddressFor(const i2p::data::IdentHash & addr)
	{
		boost::asio::ip::address_v4::bytes_type bytes;
		const uint8_t * ident = addr;
		bytes[0] = 127;
		memcpy (bytes.data ()+1, ident, 3);
		boost::asio::ip::address ourIP = boost::asio::ip::address_v4 (bytes);
		return ourIP;
	}

	boost::asio::ip::address GetLoopbackAddress6For(const i2p::data::IdentHash & addr)
	{
		boost::asio::ip::address_v6::bytes_type bytes;
		const uint8_t * ident = addr;
		bytes[0] = 0xfd;
		memcpy (bytes.data ()+1, ident, 15);
		boost::asio::ip::address ourIP = boost::asio::ip::address_v6 (bytes);
		return ourIP;
	}

#ifdef __linux__
	static void MapToLoopback(std::shared_ptr<boost::asio::ip::tcp::socket> sock, const i2p::data::IdentHash & addr, bool isV4)
	{
		if (sock)
		{
			// bind to 127.x.x.x address for ipv4
			// where x.x.x are first three bytes from ident
			// bind to fdxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx address for ipv6
			// where xx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx are first 15 bytes from ident
			auto ourIP = isV4 ? GetLoopbackAddressFor(addr) : GetLoopbackAddress6For(addr);
			boost::system::error_code ec;
			sock->bind (boost::asio::ip::tcp::endpoint (ourIP, 0), ec);
			if (ec)
				LogPrint (eLogError, "I2PTunnel: Can't bind ourIP to ", ourIP.to_string (), ": ", ec.message ());
		}
	}
#endif

	void I2PTunnelConnection::Connect (bool isUniqueLocal)
	{
		if (m_Socket)
		{
			I2PTunnelSetSocketOptions (m_Socket);
#ifdef __linux__
			if (isUniqueLocal && m_RemoteEndpoint.address ().is_loopback ())
			{
				auto ident = m_Stream->GetRemoteIdentity()->GetIdentHash();
				if (m_RemoteEndpoint.address ().is_v4 ())
				{
					m_Socket->open (boost::asio::ip::tcp::v4 ());
					MapToLoopback(m_Socket, ident, true);
				}
				else if (m_RemoteEndpoint.address ().is_v6 ())
				{
					m_Socket->open (boost::asio::ip::tcp::v6 ());
					MapToLoopback(m_Socket, ident, false);
				}
			}
#endif
			m_Socket->async_connect (m_RemoteEndpoint, std::bind (&I2PTunnelConnection::HandleConnect,
				shared_from_this (), std::placeholders::_1));
		}
	}

	void I2PTunnelConnection::Connect (const boost::asio::ip::address& localAddress)
	{
		if (m_Socket)
		{
			if (m_RemoteEndpoint.address().is_v6 ())
				m_Socket->open (boost::asio::ip::tcp::v6 ());
			else
				m_Socket->open (boost::asio::ip::tcp::v4 ());
			boost::system::error_code ec;
			m_Socket->bind (boost::asio::ip::tcp::endpoint (localAddress, 0), ec);
			if (ec)
				LogPrint (eLogError, "I2PTunnel: Can't bind to ", localAddress.to_string (), ": ", ec.message ());
		}
		Connect (false);
	}

	void I2PTunnelConnection::Terminate ()
	{
		if (Kill()) return;
		if (m_SSL) m_SSL = nullptr;
		if (m_Stream)
		{
			m_Stream->Close ();
			m_Stream = nullptr;
		}
		if (m_Socket && m_Socket->is_open ())
		{
			boost::system::error_code ec;
		#ifdef MAC_OSX
			m_Socket->cancel ();
		#endif
			m_Socket->shutdown(boost::asio::ip::tcp::socket::shutdown_send, ec); // avoid RST
			m_Socket->close ();
		}
		Done(shared_from_this ());
	}

	void I2PTunnelConnection::Receive ()
	{
		if (m_IsReceiving) return; // already receiving
		size_t bufSize = I2P_TUNNEL_CONNECTION_BUFFER_SIZE;
		size_t unsentSize = m_Stream ? m_Stream->GetSendBufferSize () : 0;
		if (unsentSize)
		{
			if (unsentSize >= I2P_TUNNEL_CONNECTION_STREAM_MAX_SEND_BUFFER_SIZE) return; // buffer is full
			if (unsentSize > I2P_TUNNEL_CONNECTION_STREAM_MAX_SEND_BUFFER_SIZE - I2P_TUNNEL_CONNECTION_BUFFER_SIZE)
				bufSize = I2P_TUNNEL_CONNECTION_STREAM_MAX_SEND_BUFFER_SIZE - unsentSize;
		}
		m_IsReceiving = true;
		if (m_SSL)
			m_SSL->async_read_some (boost::asio::buffer(m_Buffer, bufSize),
				std::bind(&I2PTunnelConnection::HandleReceive, shared_from_this (),
				std::placeholders::_1, std::placeholders::_2));
		else
			m_Socket->async_read_some (boost::asio::buffer(m_Buffer, bufSize),
				std::bind(&I2PTunnelConnection::HandleReceive, shared_from_this (),
				std::placeholders::_1, std::placeholders::_2));
	}

	void I2PTunnelConnection::HandleReceive (const boost::system::error_code& ecode, std::size_t bytes_transferred)
	{
		m_IsReceiving = false;
		if (ecode)
		{
			if (ecode != boost::asio::error::operation_aborted)
			{
				if (ecode != boost::asio::error::bad_descriptor && ecode != boost::asio::error::eof)
					LogPrint (eLogError, "I2PTunnel: Read error: ", ecode.message ());
				Terminate ();
			}
		}
		else
		{
			if (bytes_transferred < I2P_TUNNEL_CONNECTION_BUFFER_SIZE && !m_SSL)
			{
				boost::system::error_code ec;
				size_t moreBytes = m_Socket->available(ec);
				if (!ec && moreBytes && m_Stream)
				{
					// read more data from socket before sending to stream
					if (bytes_transferred + moreBytes > I2P_TUNNEL_CONNECTION_BUFFER_SIZE)
						moreBytes = I2P_TUNNEL_CONNECTION_BUFFER_SIZE - bytes_transferred;
					if (m_Stream->GetSendBufferSize () < I2P_TUNNEL_CONNECTION_STREAM_MAX_SEND_BUFFER_SIZE)
					{
						size_t remaining = I2P_TUNNEL_CONNECTION_STREAM_MAX_SEND_BUFFER_SIZE - m_Stream->GetSendBufferSize ();
						if (remaining < moreBytes) moreBytes = remaining;
					}
					else
						moreBytes = 0;
				}
				if (moreBytes)
				{
					moreBytes = boost::asio::read (*m_Socket, boost::asio::buffer(m_Buffer + bytes_transferred, moreBytes), boost::asio::transfer_all (), ec);
					if (!ec) bytes_transferred += moreBytes;
				}
			}
			WriteToStream (m_Buffer, bytes_transferred);
			Receive (); // try to receive more while being sent to stream
		}
	}

	void I2PTunnelConnection::WriteToStream (const uint8_t * buf, size_t len)
	{
		if (m_Stream)
		{
			m_Stream->AsyncSend (buf, len,
				[s = shared_from_this ()](const boost::system::error_code& ecode, size_t bytes_transferred)
				{
					if (!ecode)
						s->Receive ();
					else
						s->Terminate ();
				});
			auto owner = GetOwner ();
			if (owner) owner->UpdateLastActivityTime ();
		}
	}

	void I2PTunnelConnection::HandleWrite (const boost::system::error_code& ecode)
	{
		if (ecode)
		{
			if (ecode != boost::asio::error::operation_aborted)
			{
				if (ecode != boost::asio::error::bad_descriptor)
					LogPrint (eLogError, "I2PTunnel: Write error: ", ecode.message ());
				Terminate ();
			}
		}
		else
			StreamReceive ();
	}

	void I2PTunnelConnection::StreamReceive ()
	{
		if (m_Stream)
		{
			if (m_Stream->GetStatus () == i2p::stream::eStreamStatusNew ||
				m_Stream->GetStatus () == i2p::stream::eStreamStatusOpen) // regular
			{
				m_Stream->AsyncReceive (boost::asio::buffer (m_StreamBuffer, I2P_TUNNEL_CONNECTION_STREAM_BUFFER_SIZE),
					std::bind (&I2PTunnelConnection::HandleStreamReceive, shared_from_this (),
					std::placeholders::_1, std::placeholders::_2),
					I2P_TUNNEL_CONNECTION_MAX_IDLE);
			}
			else // closed by peer
			{
				// get remaining data
				auto len = m_Stream->ReadSome (m_StreamBuffer, I2P_TUNNEL_CONNECTION_STREAM_BUFFER_SIZE);
				if (len > 0) // still some data
					Write (m_StreamBuffer, len);
				else // no more data
					Terminate ();
			}
		}
	}

	void I2PTunnelConnection::HandleStreamReceive (const boost::system::error_code& ecode, std::size_t bytes_transferred)
	{
		if (ecode)
		{
			if (ecode != boost::asio::error::operation_aborted)
			{
				LogPrint (eLogError, "I2PTunnel: Stream read error: ", ecode.message ());
				if (bytes_transferred > 0)
					Write (m_StreamBuffer, bytes_transferred); // postpone termination
				else if (ecode == boost::asio::error::timed_out && m_Stream && m_Stream->IsOpen ())
					StreamReceive ();
				else
					Terminate ();
			}
			else
				Terminate ();
		}
		else
			Write (m_StreamBuffer, bytes_transferred);
	}

	void I2PTunnelConnection::Write (const uint8_t * buf, size_t len)
	{
		if (m_SSL)
			boost::asio::async_write (*m_SSL, boost::asio::buffer (buf, len), boost::asio::transfer_all (),
				std::bind (&I2PTunnelConnection::HandleWrite, shared_from_this (), std::placeholders::_1));
		else
			boost::asio::async_write (*m_Socket, boost::asio::buffer (buf, len), boost::asio::transfer_all (),
				std::bind (&I2PTunnelConnection::HandleWrite, shared_from_this (), std::placeholders::_1));
		auto owner = GetOwner ();
		if (owner) owner->UpdateLastActivityTime ();
	}

	void I2PTunnelConnection::HandleConnect (const boost::system::error_code& ecode)
	{
		if (ecode)
		{
			LogPrint (eLogError, "I2PTunnel: Connect error to ", m_RemoteEndpoint, " : ", ecode.message ());
			Terminate ();
		}
		else
		{
			LogPrint (eLogDebug, "I2PTunnel: Connected to ", m_RemoteEndpoint);
			if (m_SSL)
				m_SSL->async_handshake (boost::asio::ssl::stream_base::client,
					std::bind (&I2PTunnelConnection::HandleHandshake, shared_from_this (), std::placeholders::_1));
			else
				Established ();
		}
	}

	void I2PTunnelConnection::HandleHandshake (const boost::system::error_code& ecode)
	{
		if (ecode)
		{
			LogPrint (eLogError, "I2PTunnel: Handshake error: ", ecode.message ());
			Terminate ();
		}
		else
		{
			LogPrint (eLogDebug, "I2PTunnel: SSL connected");
			Established ();
		}
	}

	void I2PTunnelConnection::Established ()
	{
		StreamReceive ();
		Receive ();
	}

	void I2PClientTunnelConnectionHTTP::Write (const uint8_t * buf, size_t len)
	{
		if (m_HeaderSent)
			I2PTunnelConnection::Write (buf, len);
		else
		{
			m_InHeader.clear ();
			m_InHeader.write ((const char *)buf, len);
			std::string line;
			bool endOfHeader = false;
			while (!endOfHeader)
			{
				std::getline(m_InHeader, line);
				if (!m_InHeader.fail () && !m_InHeader.eof ())
				{
					m_NumHeaders++;
					if (m_NumHeaders > I2P_TUNNEL_MAX_NUM_HTTP_HEADERS)
					{
						LogPrint (eLogError, "I2PTunnel: HTTP headers number exceeds max ", I2P_TUNNEL_MAX_NUM_HTTP_HEADERS);
						Terminate ();
						return;
					}
					if (line == "\r") endOfHeader = true;
					else
					{
						if (!m_ConnectionSent && line.starts_with ("Connection"))
						{
							/* close connection, if not Connection: (U|u)pgrade (for websocket) */
							auto x = line.find("pgrade");
							if (x != std::string::npos && x && std::tolower(line[x - 1]) == 'u')
								m_OutHeader << line << "\r\n";
							else
								m_OutHeader << "Connection: close\r\n";

							m_ConnectionSent = true;
						}
						else if (!m_ProxyConnectionSent && line.starts_with ("Proxy-Connection"))
						{
							m_OutHeader << "Proxy-Connection: close\r\n";
							m_ProxyConnectionSent = true;
						}
						else
							m_OutHeader << line << "\n";
					}
				}
				else
				{
					if (line.length () > I2P_TUNNEL_HTTP_MAX_HEADER_SIZE)
					{
						LogPrint (eLogError, "I2PTunnel: HTTP header line exceeds max size ", I2P_TUNNEL_HTTP_MAX_HEADER_SIZE);
						Terminate ();
						return;
					}
					// insert incomplete line back
					m_InHeader.clear ();
					m_InHeader << line;
					break;
				}
			}

			if (endOfHeader)
			{
				if (!m_ConnectionSent) m_OutHeader << "Connection: close\r\n";
				if (!m_ProxyConnectionSent) m_OutHeader << "Proxy-Connection: close\r\n";
				m_OutHeader << "\r\n"; // end of header
				m_OutHeader << m_InHeader.view ().substr (m_InHeader.tellg ()); // data right after header
				m_InHeader.str ("");
				m_HeaderSent = true;
				I2PTunnelConnection::Write ((const uint8_t *)m_OutHeader.view ().data (), m_OutHeader.view ().size ());
			}
			else if (m_OutHeader.view ().size () < I2P_TUNNEL_HTTP_MAX_HEADER_SIZE && m_InHeader.view ().size () < I2P_TUNNEL_HTTP_MAX_HEADER_SIZE)
				StreamReceive (); // read more header
			else
			{
				LogPrint (eLogError, "I2PTunnel: HTTP header exceeds max size ", I2P_TUNNEL_HTTP_MAX_HEADER_SIZE);
				Terminate ();
			}
		}
	}

	I2PServerTunnelConnectionHTTP::I2PServerTunnelConnectionHTTP (std::shared_ptr<I2PService> owner, std::shared_ptr<i2p::stream::Stream> stream,
		const boost::asio::ip::tcp::endpoint& target, const std::string& host, const std::string& XI2P,
	    std::shared_ptr<boost::asio::ssl::context> sslCtx):
		I2PTunnelConnection (owner, stream, target, sslCtx), m_Host (host), m_XI2P (XI2P),
		m_HeaderSent (false), m_ResponseHeaderSent (false),
		m_IsUpgradeRequested (false), m_IsUpgraded (false),
		m_IsStreamReceiveStalled (false), m_IsPendingDataSent (false), m_NumHeaders (0)
	{
		if (sslCtx)
			SSL_set_tlsext_host_name(GetSSL ()->native_handle(), host.c_str ());
	}

	void I2PServerTunnelConnectionHTTP::Write (const uint8_t * buf, size_t len)
	{
		if (m_HeaderSent)
		{
			if (m_IsUpgradeRequested && !m_IsPendingDataSent)
			{
				// hold until 101, might be a next request without X-I2P headers
				m_PendingData.append ((const char *)buf, len);
				if (m_IsUpgraded)
					SendPendingData ();
				else
					m_IsStreamReceiveStalled = true;
				return;
			}
			if (!m_PendingData.empty ())
				std::string ().swap (m_PendingData); // written already
			I2PTunnelConnection::Write (buf, len);
		}
		else
		{
			m_InHeader.clear ();
			m_InHeader.write ((const char *)buf, len);
			std::string line;
			bool endOfHeader = false, connection = false;
			while (!endOfHeader)
			{
				std::getline(m_InHeader, line);
				if (m_InHeader.fail ()) break;
				if (!m_InHeader.eof ())
				{
					if (line == "\r") endOfHeader = true;
					else
					{
						m_NumHeaders++;
						if (m_NumHeaders > I2P_TUNNEL_MAX_NUM_HTTP_HEADERS)
						{
							LogPrint (eLogError, "I2PTunnel: HTTP headers number exceeds max ", I2P_TUNNEL_MAX_NUM_HTTP_HEADERS);
							Terminate ();
							return;
						}
						// strip up some headers
						static constexpr std::array<std::string_view, 2> excluded // list of excluded headers
						{
							"Keep-Alive:", "X-I2P"
						};
						bool matched = false;
						for (const auto& it: excluded)
							if (boost::istarts_with (line, it))
							{
								matched = true;
								break;
							}
						if (matched) continue;

						// replace some headers
						if (!m_Host.empty () && boost::istarts_with (line, "Host:"))
							m_OutHeader << "Host: " << m_Host << "\r\n"; // override host
						else if (boost::istarts_with (line, "Connection:"))
						{
							auto x = line.find("pgrade");
							if (x != std::string::npos && x && std::tolower(static_cast<unsigned char>(line[x - 1])) == 'u') // upgrade or Upgrade
							{
								m_OutHeader << line << "\n";
								m_IsUpgradeRequested = true;
							}
							else
								m_OutHeader << "Connection: close\r\n";
							connection = true;
						}
						else // forward as is
							m_OutHeader << line << "\n";
					}
				}
				else
				{
					if (line.length () > I2P_TUNNEL_HTTP_MAX_HEADER_SIZE)
					{
						LogPrint (eLogError, "I2PTunnel: HTTP header line exceeds max size ", I2P_TUNNEL_HTTP_MAX_HEADER_SIZE);
						Terminate ();
						return;
					}
					// insert incomplete line back
					m_InHeader.clear ();
					m_InHeader << line;
					break;
				}
			}

			if (endOfHeader)
			{
				// add Connection if not presented
				if (!connection)
					m_OutHeader << "Connection: close\r\n";
				// add X-I2P fields
				m_OutHeader << m_XI2P;
				// end of header
				m_OutHeader << "\r\n";

				if (m_IsUpgradeRequested)
					m_PendingData = m_InHeader.view ().substr (m_InHeader.tellg ());
				else
					m_OutHeader << m_InHeader.view ().substr (m_InHeader.tellg ()); // data right after header
				m_InHeader.str ("");
				m_HeaderSent = true;
				I2PTunnelConnection::Write ((const uint8_t *)m_OutHeader.view ().data (), m_OutHeader.view ().size ());
			}
			else  if (m_OutHeader.view ().size () < I2P_TUNNEL_HTTP_MAX_HEADER_SIZE && m_InHeader.view ().size () < I2P_TUNNEL_HTTP_MAX_HEADER_SIZE)
				StreamReceive (); // read more header
			else
			{
				LogPrint (eLogError, "I2PTunnel: HTTP header exceeds max size ", I2P_TUNNEL_HTTP_MAX_HEADER_SIZE);
				Terminate ();
			}
		}
	}

	void I2PServerTunnelConnectionHTTP::SendPendingData ()
	{
		m_IsPendingDataSent = true;
		if (!m_PendingData.empty ())
			I2PTunnelConnection::Write ((const uint8_t *)m_PendingData.data (), m_PendingData.size ());
		else
			StreamReceive ();
	}

	void I2PServerTunnelConnectionHTTP::WriteToStream (const uint8_t * buf, size_t len)
	{
		if (m_ResponseHeaderSent)
			I2PTunnelConnection::WriteToStream (buf, len);
		else
		{
			m_InHeader.clear ();
			if (m_InHeader.view ().empty ()) m_OutHeader.str (""); // start of response
			m_InHeader.write ((const char *)buf, len);
			std::string line;
			bool endOfHeader = false;
			while (!endOfHeader)
			{
				std::getline(m_InHeader, line);
				if (m_InHeader.fail ()) break;
				if (!m_InHeader.eof ())
				{
					if (line == "\r") endOfHeader = true;
					else
					{
						static constexpr std::array<std::string_view, 5> excluded // list of excluded headers
						{
							"Server:", "Date:", "X-Runtime:", "X-Powered-By:", "Proxy"
						};
						bool matched = false;
						for (const auto& it: excluded)
							if (boost::istarts_with (line, it))
							{
								matched = true;
								break;
							}
						if (!matched)
							m_OutHeader << line << "\n";
					}
				}
				else
				{
					// insert incomplete line back
					m_InHeader.clear ();
					m_InHeader << line;
					break;
				}
			}

			if (endOfHeader)
			{
				if (m_IsUpgradeRequested)
				{
					auto status = m_OutHeader.view ();
					auto sp = status.find (' ');
					if (sp != std::string_view::npos && status.substr (sp + 1, 3) == "101" &&
						sp + 4 < status.size () && (status[sp + 4] == ' ' || status[sp + 4] == '\r'))
						m_IsUpgraded = true;
					else
						LogPrint (eLogWarning, "I2PTunnel: HTTP upgrade was not accepted, further client data is dropped");
				}
				m_OutHeader << "\r\n"; // end of header
				m_OutHeader << m_InHeader.view ().substr (m_InHeader.tellg ()); // data right after header
				m_InHeader.str ("");
				m_ResponseHeaderSent = true;
				I2PTunnelConnection::WriteToStream ((const uint8_t *)m_OutHeader.view ().data (), m_OutHeader.view ().size ());
				m_OutHeader.str ("");
				if (m_IsUpgraded && m_IsStreamReceiveStalled)
				{
					m_IsStreamReceiveStalled = false;
					SendPendingData ();
				}
			}
			else
				Receive ();
		}
	}

	I2PTunnelConnectionIRC::I2PTunnelConnectionIRC (std::shared_ptr<I2PService> owner, std::shared_ptr<i2p::stream::Stream> stream,
		const boost::asio::ip::tcp::endpoint& target, const std::string& webircpass,
	    std::shared_ptr<boost::asio::ssl::context> sslCtx):
		I2PTunnelConnection (owner, stream, target, sslCtx), m_From (stream->GetRemoteIdentity ()),
		m_NeedsWebIrc (webircpass.length() ? true : false), m_WebircPass (webircpass)
	{
	}

	void I2PTunnelConnectionIRC::Write (const uint8_t * buf, size_t len)
	{
		m_OutPacket.str ("");
		if (m_NeedsWebIrc)
		{
			m_NeedsWebIrc = false;
			m_OutPacket << "WEBIRC " << m_WebircPass << " cgiirc " << context.GetAddressBook ().ToAddress (m_From->GetIdentHash ())
				<< " " << GetSocket ()->local_endpoint ().address () << std::endl;
		}

		m_InPacket.clear ();
		m_InPacket.write ((const char *)buf, len);

		while (!m_InPacket.eof () && !m_InPacket.fail ())
		{
			std::string line;
			std::getline (m_InPacket, line);
			if (line.length () == 0 && m_InPacket.eof ())
				m_InPacket.str ("");
			auto pos = line.find ("USER");
			if (!pos) // start of line
			{
				pos = line.find (" ");
				if (pos != std::string::npos) pos = line.find (" ", pos + 1);
				auto nextpos = (pos != std::string::npos) ? line.find (" ", pos + 1) : std::string::npos;
				if (pos == std::string::npos || nextpos == std::string::npos)
					m_OutPacket << line << '\n'; // malformed USER line, pass through unmodified
				else
				{
					m_OutPacket << line.substr (0, pos + 1);
					m_OutPacket << context.GetAddressBook ().ToAddress (m_From->GetIdentHash ());
					m_OutPacket << line.substr (nextpos) << '\n';
				}
			}
			else
				m_OutPacket << line << '\n';
		}
		I2PTunnelConnection::Write ((const uint8_t *)m_OutPacket.view ().data (), m_OutPacket.view ().size ());
	}


	/* This handler tries to establish a connection with the desired server and dies if it fails to do so */
	class I2PClientTunnelHandler: public I2PServiceHandler, public std::enable_shared_from_this<I2PClientTunnelHandler>
	{
		public:
			I2PClientTunnelHandler (std::shared_ptr<I2PService> parent, std::shared_ptr<const Address> address,
				uint16_t destinationPort, std::shared_ptr<boost::asio::ip::tcp::socket> socket):
				I2PServiceHandler(parent), m_Address(address),
				m_DestinationPort (destinationPort), m_Socket(socket) {};
			void Handle() override;
			void Terminate();
		private:
			void HandleStreamRequestComplete (std::shared_ptr<i2p::stream::Stream> stream);
			std::shared_ptr<const Address> m_Address;
			uint16_t m_DestinationPort;
			std::shared_ptr<boost::asio::ip::tcp::socket> m_Socket;
	};

	void I2PClientTunnelHandler::Handle()
	{
		auto owner = GetOwner ();
		if (!owner) return;
		owner->UpdateLastActivityTime ();
		owner->CreateStream (
			std::bind (&I2PClientTunnelHandler::HandleStreamRequestComplete, shared_from_this(), std::placeholders::_1),
			m_Address, m_DestinationPort);
	}

	void I2PClientTunnelHandler::HandleStreamRequestComplete (std::shared_ptr<i2p::stream::Stream> stream)
	{
		if (stream)
		{
			if (Kill()) return;
			if (m_Socket && m_Socket->is_open ())
			{
				LogPrint (eLogDebug, "I2PTunnel: New connection");
				auto owner = GetOwner ();
				if (!owner) { Done (shared_from_this ()); return; }
				auto connection = std::make_shared<I2PTunnelConnection>(owner, m_Socket, stream);
				owner->AddHandler (connection);
				connection->I2PConnect ();
				Done(shared_from_this());
			}
			else
			{
				stream->AsyncClose ();
				Terminate ();
			}
		}
		else
		{
			LogPrint (eLogError, "I2PTunnel: Client Tunnel Issue when creating the stream, check the previous warnings for more info.");
			Terminate();
		}
	}

	void I2PClientTunnelHandler::Terminate()
	{
		if (Kill()) return;
		if (m_Socket)
		{
			m_Socket->close();
			m_Socket = nullptr;
		}
		Done(shared_from_this());
	}

	// destination is a comma separated list, so one tunnel can serve several servers
	static std::vector<std::string> SplitDestinations (const std::string& destination)
	{
		std::vector<std::string> destinations;
		boost::split (destinations, destination, boost::is_any_of (","), boost::token_compress_on);
		for (auto& it: destinations) boost::trim (it);
		destinations.erase (std::remove (destinations.begin (), destinations.end (), ""), destinations.end ());
		return destinations;
	}

	I2PClientTunnel::I2PClientTunnel (const std::string& name, const std::string& destination,
		const std::string& address, uint16_t port, std::shared_ptr<ClientDestination> localDestination, uint16_t destinationPort):
		TCPIPAcceptor (address, port, localDestination), m_Name (name),
		m_Destinations (SplitDestinations (destination)), m_Addresses (m_Destinations.size ()),
		m_NextAddress (0), m_DestinationPort (destinationPort), m_KeepAliveInterval (0)
	{
	}

	void I2PClientTunnel::Start ()
	{
		TCPIPAcceptor::Start ();
		GetAddress ();
		if (m_KeepAliveInterval)
			ScheduleKeepAliveTimer ();
	}

	void I2PClientTunnel::Stop ()
	{
		TCPIPAcceptor::Stop();
		for (auto& it: m_Addresses) it = nullptr;
		if (m_KeepAliveTimer) m_KeepAliveTimer->cancel ();
	}

	std::string I2PClientTunnel::GetRemoteDestination () const
	{
		std::string dest;
		for (const auto& it: m_Destinations)
		{
			if (!dest.empty ()) dest += ",";
			dest += it;
		}
		return dest;
	}

	void I2PClientTunnel::SetKeepAliveInterval (uint32_t keepAliveInterval)
	{
		m_KeepAliveInterval = keepAliveInterval;
		if (m_KeepAliveInterval)
			m_KeepAliveTimer.reset (new boost::asio::steady_timer (GetLocalDestination ()->GetService ()));
	}

	/* HACK: maybe we should create a caching IdentHash provider in AddressBook */
	std::shared_ptr<const Address> I2PClientTunnel::GetAddress ()
	{
		// round-robin over the destinations, skipping those we can't resolve,
		// so one dead server doesn't block the tunnel
		for (size_t tried = 0; tried < m_Destinations.size (); tried++)
		{
			auto i = m_NextAddress;
			m_NextAddress = (m_NextAddress + 1) % m_Destinations.size ();
			if (!m_Addresses[i])
			{
				m_Addresses[i] = i2p::client::context.GetAddressBook ().GetAddress (m_Destinations[i]);
				if (!m_Addresses[i])
					LogPrint (eLogWarning, "I2PTunnel: Remote destination ", m_Destinations[i], " not found");
			}
			if (m_Addresses[i]) return m_Addresses[i];
		}
		return nullptr;
	}

	std::shared_ptr<I2PServiceHandler> I2PClientTunnel::CreateHandler(std::shared_ptr<boost::asio::ip::tcp::socket> socket)
	{
		auto address = GetAddress ();
		if (address)
			return std::make_shared<I2PClientTunnelHandler>(shared_from_this (), address, m_DestinationPort, socket);
		else
			return nullptr;
	}

	void I2PClientTunnel::ScheduleKeepAliveTimer ()
	{
		if (m_KeepAliveTimer)
		{
			m_KeepAliveTimer->expires_after (std::chrono::seconds (m_KeepAliveInterval));
			m_KeepAliveTimer->async_wait (std::bind (&I2PClientTunnel::HandleKeepAliveTimer,
				this, std::placeholders::_1));
		}
	}

	void I2PClientTunnel::HandleKeepAliveTimer (const boost::system::error_code& ecode)
	{
		if (ecode != boost::asio::error::operation_aborted)
		{
			// ping every resolved destination, otherwise the spare ones go cold
			for (const auto& address: m_Addresses)
			{
				if (!address || !address->IsValid ()) continue;
				if (address->IsIdentHash ())
					GetLocalDestination ()->SendPing (address->identHash);
				else
					GetLocalDestination ()->SendPing (address->blindedPublicKey);
			}
			ScheduleKeepAliveTimer ();
		}
	}

	I2PServerTunnel::I2PServerTunnel (const std::string& name, const std::string& address,
		uint16_t port, std::shared_ptr<ClientDestination> localDestination, uint16_t inport, bool gzip):
		I2PService (localDestination), m_IsUniqueLocal(true), m_IsDefaultAcceptor (false), m_Name (name), m_Address (address), m_Port (port), m_IsAccessList (false)
	{
		m_PortDestination = localDestination->GetStreamingDestination (inport);
		if (!m_PortDestination) // default destination
			m_PortDestination = localDestination->CreateStreamingDestination (inport, gzip);
	}

	void I2PServerTunnel::Start ()
	{
		m_Endpoint.port (m_Port);
		boost::system::error_code ec;
		auto addr = boost::asio::ip::make_address (m_Address, ec);
		if (!ec)
			m_Endpoint.address (addr);
		else
			Resolve (nullptr);
		Accept ();
	}

	void I2PServerTunnel::DetachAcceptor ()
	{
		if (m_PortDestination)
			m_PortDestination->ResetAcceptor ();
		auto localDestination = GetLocalDestination ();
		// the default acceptor may belong to another tunnel on the same destination
		if (localDestination && m_IsDefaultAcceptor)
		{
			localDestination->StopAcceptingStreams ();
			m_IsDefaultAcceptor = false;
		}
	}

	void I2PServerTunnel::Stop ()
	{
		DetachAcceptor ();
		if (m_Resolver)
			m_Resolver->cancel ();

		ClearHandlers ();
	}

	bool I2PServerTunnel::Resolve (std::shared_ptr<i2p::stream::Stream> stream)
	{
		if (m_Resolver) return false; // already resolving
		m_Resolver = std::make_shared<boost::asio::ip::tcp::resolver>(GetService ());
		m_Resolver->async_resolve (m_Address, "",
			std::bind (&I2PServerTunnel::HandleResolve, this,
				std::placeholders::_1, std::placeholders::_2, stream));
		return true;
	}

	void I2PServerTunnel::HandleResolve (const boost::system::error_code& ecode, boost::asio::ip::tcp::resolver::results_type endpoints,
		std::shared_ptr<i2p::stream::Stream> stream)
	{
		m_Resolver = nullptr;
		if (!ecode)
		{
			bool found = false;
			boost::asio::ip::tcp::endpoint ep;
			if (m_LocalAddress)
			{
				for (const auto& it: endpoints)
				{
					ep = it;
					if (!ep.address ().is_unspecified ())
					{
						if (ep.address ().is_v4 ())
						{
							if (m_LocalAddress->is_v4 ()) found = true;
						}
						else if (ep.address ().is_v6 ())
						{
							if (i2p::util::net::IsYggdrasilAddress (ep.address ()))
							{
								if (i2p::util::net::IsYggdrasilAddress (*m_LocalAddress))
									found = true;
							}
							else if (m_LocalAddress->is_v6 ())
								found = true;
						}
					}
					if (found) break;
				}
			}
			else
			{
				found = true;
				ep = *endpoints.begin (); // first available
			}
			if (!found)
			{
				LogPrint (eLogError, "I2PTunnel: Unable to resolve ", m_Address, " to compatible address");
				return;
			}

			auto addr = ep.address ();
			LogPrint (eLogInfo, "I2PTunnel: Server tunnel ", (*endpoints.begin ()).host_name (), " has been resolved to ", addr);
			m_Endpoint.address (addr);
			if (stream)
				Connect (stream);
		}
		else
			LogPrint (eLogError, "I2PTunnel: Unable to resolve server tunnel address ", m_Address, ": ", ecode.message ());
	}

	void I2PServerTunnel::SetAccessList (const std::set<i2p::data::IdentHash>& accessList)
	{
		m_AccessList = accessList;
		m_IsAccessList = true;
	}

	void I2PServerTunnel::SetLocalAddress (const std::string& localAddress)
	{
		boost::system::error_code ec;
		auto addr = boost::asio::ip::make_address(localAddress, ec);
		if (!ec)
			m_LocalAddress.reset (new boost::asio::ip::address (addr));
		else
			LogPrint (eLogError, "I2PTunnel: Can't set local address ", localAddress);
	}

	void I2PServerTunnel::SetSSL (bool ssl)
	{
		if (ssl)
		{
			m_SSLCtx = std::make_shared<boost::asio::ssl::context> (boost::asio::ssl::context::sslv23);
			m_SSLCtx->set_verify_mode(boost::asio::ssl::context::verify_none);
		}
		else
			m_SSLCtx = nullptr;
	}

	void I2PServerTunnel::Accept ()
	{
		if (m_PortDestination)
			m_PortDestination->SetAcceptor (std::bind (&I2PServerTunnel::HandleAccept, this, std::placeholders::_1));

		auto localDestination = GetLocalDestination ();
		if (localDestination)
		{
			if (!localDestination->IsAcceptingStreams ()) // set it as default if not set yet
			{
				localDestination->AcceptStreams (std::bind (&I2PServerTunnel::HandleAccept, this, std::placeholders::_1));
				m_IsDefaultAcceptor = true;
			}
		}
		else
			LogPrint (eLogError, "I2PTunnel: Local destination not set for server tunnel");
	}

	void I2PServerTunnel::HandleAccept (std::shared_ptr<i2p::stream::Stream> stream)
	{
		if (stream)
		{
			if (m_IsAccessList)
			{
				if (!m_AccessList.count (stream->GetRemoteIdentity ()->GetIdentHash ()))
				{
					LogPrint (eLogWarning, "I2PTunnel: Address ", stream->GetRemoteIdentity ()->GetIdentHash ().ToBase32 (), " is not in white list. Incoming connection dropped");
					stream->Close ();
					return;
				}
			}
			if (!m_Endpoint.address ().is_unspecified ())
				Connect (stream);
			else if (!Resolve (stream))
			{
				LogPrint (eLogWarning, "I2PTunnel: Address ", m_Address, " can't be resolved. Incoming connection dropped");
				stream->Close ();
				return;
			}
		}
	}

	void I2PServerTunnel::Connect (std::shared_ptr<i2p::stream::Stream> stream)
	{
		// new connection
		auto conn = CreateI2PConnection (stream);
		AddHandler (conn);
		if (m_LocalAddress)
			conn->Connect (*m_LocalAddress);
		else
			conn->Connect (m_IsUniqueLocal);
	}

	std::shared_ptr<I2PTunnelConnection> I2PServerTunnel::CreateI2PConnection (std::shared_ptr<i2p::stream::Stream> stream)
	{
		return std::make_shared<I2PTunnelConnection> (shared_from_this (), stream, GetEndpoint (), m_SSLCtx);

	}

	I2PServerTunnelHTTP::I2PServerTunnelHTTP (const std::string& name, const std::string& address,
		uint16_t port, std::shared_ptr<ClientDestination> localDestination,
		const std::string& host, uint16_t inport, bool gzip, bool i2pheaders):
		I2PServerTunnel (name, address, port, localDestination, inport, gzip),
		m_Host (host), m_I2PHeaders (i2pheaders)
	{
	}

	std::shared_ptr<I2PTunnelConnection> I2PServerTunnelHTTP::CreateI2PConnection (std::shared_ptr<i2p::stream::Stream> stream)
	{
		if (m_I2PHeaders && (m_XI2P.empty () || stream->GetRemoteIdentity () != m_From.lock ()))
		{
			auto from = stream->GetRemoteIdentity ();
			m_From = from;
			std::stringstream ss;
			ss << X_I2P_DEST_B32 << ": " << context.GetAddressBook ().ToAddress(from->GetIdentHash ()) << "\r\n";
			ss << X_I2P_DEST_HASH << ": " << from->GetIdentHash ().ToBase64 () << "\r\n";
			ss << X_I2P_DEST_B64 << ": " << from->ToBase64 () << "\r\n";
			m_XI2P = ss.str ();
		}
		return std::make_shared<I2PServerTunnelConnectionHTTP> (shared_from_this (), stream, GetEndpoint (), m_Host, m_XI2P, GetSSLCtx ());
	}

	I2PServerTunnelIRC::I2PServerTunnelIRC (const std::string& name, const std::string& address,
		uint16_t port, std::shared_ptr<ClientDestination> localDestination,
		const std::string& webircpass, uint16_t inport, bool gzip):
		I2PServerTunnel (name, address, port, localDestination, inport, gzip),
		m_WebircPass (webircpass)
	{
	}

	std::shared_ptr<I2PTunnelConnection> I2PServerTunnelIRC::CreateI2PConnection (std::shared_ptr<i2p::stream::Stream> stream)
	{
		return std::make_shared<I2PTunnelConnectionIRC> (shared_from_this (), stream, GetEndpoint (), m_WebircPass, GetSSLCtx ());
	}
}
}

