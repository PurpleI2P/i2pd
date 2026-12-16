/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef I2PSERVICE_H__
#define I2PSERVICE_H__

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_set>
#include <memory>
#include <boost/asio.hpp>
#include "Destination.h"
#include "Identity.h"
#include "AddressBook.h"

namespace i2p
{
namespace client
{
	constexpr int I2P_SERVICE_READINESS_CHECK_INTERVAL = 1; // in seconds
	constexpr uint64_t I2P_SERVICE_MIN_CLOSE_IDLE_TIME = 30000; // in milliseconds

	class I2PServiceHandler;
	class I2PService : public std::enable_shared_from_this<I2PService>
	{
		public:

			typedef std::function<void(const boost::system::error_code &)> ReadyCallback;

		public:

			I2PService (std::shared_ptr<ClientDestination> localDestination = nullptr);
			I2PService (i2p::data::SigningKeyType kt);
			virtual ~I2PService ();

			inline void AddHandler (std::shared_ptr<I2PServiceHandler> conn)
			{
				std::unique_lock<std::mutex> l(m_HandlersMutex);
				m_Handlers.insert(conn);
			}
			inline void RemoveHandler (std::shared_ptr<I2PServiceHandler> conn)
			{
				std::unique_lock<std::mutex> l(m_HandlersMutex);
				m_Handlers.erase(conn);
			}
			void ClearHandlers ();

			void SetConnectTimeout(uint64_t timeout);
			void SetCloseIdleTime (uint64_t idleTime);
			void SetNewDestOnResume (bool newDestOnResume) { m_NewDestOnResume = newDestOnResume; }
			void UpdateLastActivityTime ();

			void AddReadyCallback(ReadyCallback cb);

			inline std::shared_ptr<ClientDestination> GetLocalDestination () { return m_LocalDestination; }
			inline std::shared_ptr<const ClientDestination> GetLocalDestination () const { return m_LocalDestination; }
			inline void SetLocalDestination (std::shared_ptr<ClientDestination> dest)
			{
				if (m_LocalDestination) m_LocalDestination->Release ();
				if (dest) dest->Acquire ();
				m_LocalDestination = dest;
			}
			void CreateStream (StreamRequestComplete streamRequestComplete, std::string_view dest, uint16_t port = 0);
			void CreateStream(StreamRequestComplete complete, std::shared_ptr<const Address> address, uint16_t port);
			auto& GetService () { return m_LocalDestination->GetService (); }

			virtual void Start ();
			virtual void Stop ();

			virtual const char* GetName() const { return "Generic I2P Service"; }

		protected:

			template<typename Callback>
			void IterateHandlers (Callback&& callback)
			{
				std::unique_lock<std::mutex> l(m_HandlersMutex);
				for (auto it: m_Handlers)
					callback (it);
			}

		private:

			void TriggerReadyCheckTimer();
			void HandleReadyCheckTimer(const boost::system::error_code & ec);
			void ScheduleIdleCheckTimer ();
			void HandleIdleCheckTimer(const boost::system::error_code & ec);
			void Resume ();

		private:

			std::shared_ptr<ClientDestination> m_LocalDestination;
			std::unordered_set<std::shared_ptr<I2PServiceHandler> > m_Handlers;
			std::mutex m_HandlersMutex;
			std::vector<std::pair<ReadyCallback, uint64_t> > m_ReadyCallbacks;
			boost::asio::steady_timer m_ReadyTimer;
			bool m_ReadyTimerTriggered;
			uint64_t m_ConnectTimeout; // in seconds
			uint64_t m_CloseIdleTime; // in milliseconds
			bool m_NewDestOnResume;
			uint64_t m_LastActivityTime; // monotonic milliseconds
			std::unique_ptr<boost::asio::steady_timer> m_IdleCheckTimer;

			static constexpr size_t NEVER_TIMES_OUT = 0;

		public:

			bool isUpdated; // transient, used during reload only
	};

	/*Simple interface for I2PHandlers, allows detection of finalization amongst other things */
	class I2PServiceHandler
	{
		public:

			I2PServiceHandler(std::shared_ptr<I2PService> parent) : m_Service(parent)
#if __cplusplus < 202002L // C++20
				, m_Dead ATOMIC_FLAG_INIT // {0}
#endif
			{ }
			virtual ~I2PServiceHandler() { }
			//If you override this make sure you call it from the children
			virtual void Handle() {}; //Start handling the socket
			virtual void Start () {};

			void Terminate () { Kill (); };

		protected:

			// Call when terminating or handing over to avoid race conditions
			inline bool Kill () { return m_Dead.test_and_set (); }
			// Call when done to clean up (make sure Kill is called first)
			inline void Done (std::shared_ptr<I2PServiceHandler> me) { auto owner = GetOwner (); if (owner) owner->RemoveHandler (me); }
			// Call to talk with the owner
			// the owner may be destroyed while a handler is still working on
			// another thread, so it is only reachable through a weak pointer
			inline std::shared_ptr<I2PService> GetOwner () const { return m_Service.lock (); }

		private:

			std::weak_ptr<I2PService> m_Service;
			std::atomic_flag m_Dead; //To avoid cleaning up multiple times
	};

	const size_t SOCKETS_PIPE_BUFFER_SIZE = 8192 * 8;

	// bidirectional pipe for 2 stream sockets
	template<typename SocketUpstream, typename SocketDownstream>
	class SocketsPipe: public I2PServiceHandler,
		public std::enable_shared_from_this<SocketsPipe<SocketUpstream, SocketDownstream> >
	{
		public:

			SocketsPipe(std::shared_ptr<I2PService> owner, std::shared_ptr<SocketUpstream> upstream, std::shared_ptr<SocketDownstream> downstream):
				I2PServiceHandler(owner), m_up(upstream), m_down(downstream)
			{
				try
				{
					boost::asio::socket_base::receive_buffer_size option(SOCKETS_PIPE_BUFFER_SIZE);
					upstream->set_option(option);
					downstream->set_option(option);
				}
				catch (boost::system::system_error& ex)
				{
					std::string name;
					if (GetOwner ())
						name = GetOwner ()->GetName ();
					LogPrint(eLogWarning, "SocketsPipe: ", name, " failed to set receive buffer size: " , ex.what());
				}
			}
			~SocketsPipe() { Terminate(); }

			void Start() override
			{
				Transfer (m_up, m_down, m_upstream_to_down_buf, SOCKETS_PIPE_BUFFER_SIZE); // receive from upstream
				Transfer (m_down, m_up, m_downstream_to_up_buf, SOCKETS_PIPE_BUFFER_SIZE); // receive from upstream
			}

		private:

			void Terminate()
			{
				if(Kill()) return;
				if (m_up)
				{
					if (m_up->is_open())
						m_up->close();
					m_up = nullptr;
				}
				if (m_down)
				{
					if (m_down->is_open())
						m_down->close();
					m_down = nullptr;
				}
				Done(SocketsPipe<SocketUpstream, SocketDownstream>::shared_from_this());
			}

			template<typename From, typename To>
			void Transfer (std::shared_ptr<From> from, std::shared_ptr<To> to, uint8_t * buf, size_t len)
			{
				if (!from || !to || !buf) return;
				auto s = SocketsPipe<SocketUpstream, SocketDownstream>::shared_from_this ();
				from->async_read_some(boost::asio::buffer(buf, len),
					[from, to, s, buf, len](const boost::system::error_code& ecode, std::size_t transferred)
				    {
						if (ecode == boost::asio::error::operation_aborted) return;
						if (!ecode)
						{
							boost::asio::async_write(*to, boost::asio::buffer(buf, transferred), boost::asio::transfer_all(),
								[from, to, s, buf, len](const boost::system::error_code& ecode, std::size_t transferred)
				    			{
									(void) transferred;
									if (ecode == boost::asio::error::operation_aborted) return;
									if (!ecode)
										s->Transfer (from, to, buf, len);
									else
									{
										LogPrint(eLogWarning, "SocketsPipe: Write error:" , ecode.message());
										s->Terminate();
									}
								});
						}
						else
						{
							LogPrint(eLogWarning, "SocketsPipe: Read error:" , ecode.message());
							s->Terminate();
						}
					});
			}

		private:

			uint8_t m_upstream_to_down_buf[SOCKETS_PIPE_BUFFER_SIZE], m_downstream_to_up_buf[SOCKETS_PIPE_BUFFER_SIZE];
			std::shared_ptr<SocketUpstream> m_up;
			std::shared_ptr<SocketDownstream> m_down;
	};

	template<typename SocketUpstream, typename SocketDownstream>
	std::shared_ptr<I2PServiceHandler> CreateSocketsPipe (std::shared_ptr<I2PService> owner, std::shared_ptr<SocketUpstream> upstream, std::shared_ptr<SocketDownstream> downstream)
	{
		return std::make_shared<SocketsPipe<SocketUpstream, SocketDownstream> >(owner, upstream, downstream);
	}

	//This is a service that listens for connections on the IP network or local socket and interacts with I2P
	template<typename Protocol>
	class ServiceAcceptor: public I2PService
	{
		public:

			ServiceAcceptor (const typename Protocol::endpoint& localEndpoint, std::shared_ptr<ClientDestination> localDestination = nullptr) :
				I2PService(localDestination), m_LocalEndpoint (localEndpoint) {}

			virtual ~ServiceAcceptor () { Stop(); }
			void Start () override
			{
				I2PService::Start ();
				m_Acceptor.reset (new typename Protocol::acceptor (GetService (), m_LocalEndpoint));
				// update the local end point in case port has been set zero and got updated now
				m_LocalEndpoint = m_Acceptor->local_endpoint();
				m_Acceptor->listen ();
				Accept ();
			}
			void Stop () override
			{
				if (m_Acceptor)
				{
					m_Acceptor->close();
					m_Acceptor.reset (nullptr);
				}
				ClearHandlers();
				I2PService::Stop ();
			}
			const typename Protocol::endpoint& GetLocalEndpoint () const { return m_LocalEndpoint; };

			const char* GetName() const override { return "Generic TCP/IP accepting daemon"; }

		protected:

			virtual std::shared_ptr<I2PServiceHandler> CreateHandler(std::shared_ptr<typename Protocol::socket> socket) = 0;

		private:

			void Accept()
			{
				auto newSocket = std::make_shared<typename Protocol::socket> (GetService ());
				m_Acceptor->async_accept (*newSocket,
					[newSocket, this](const boost::system::error_code& ecode)
				    {
						if (ecode == boost::asio::error::operation_aborted) return;
						if (!ecode)
						{
							LogPrint(eLogDebug, "ServiceAcceptor: ", GetName(), " accepted");
							auto handler = CreateHandler(newSocket);
							if (handler)
							{
								AddHandler(handler);
								handler->Handle();
							}
							else
								newSocket->close();
							Accept();
						}
						else
							LogPrint (eLogError, "ServiceAcceptor: ", GetName(), " closing socket on accept because: ", ecode.message ());
					});
			}

		private:

			typename Protocol::endpoint m_LocalEndpoint;
			std::unique_ptr<typename Protocol::acceptor> m_Acceptor;
	};

	class TCPIPAcceptor: public ServiceAcceptor<boost::asio::ip::tcp>
	{
		public:

			TCPIPAcceptor (const std::string& address, uint16_t port, std::shared_ptr<ClientDestination> localDestination = nullptr) :
				ServiceAcceptor (boost::asio::ip::tcp::endpoint (boost::asio::ip::make_address(address), port), localDestination) {}
	};

	// Removes a local socket file; other file types return std::errc::not_a_socket
	void RemoveLocalSocketFile (const std::string& path, std::error_code& ec);

	inline const char* GetLocalSocketsUnsupportedMessage ()
	{
#if defined(_WIN32)
		return "Local (UNIX) sockets are not supported on this system (Windows 10 1803+ required)";
#else
		return "Local (UNIX) sockets are not supported on this system";
#endif
	}

	// Connection accepted over TCP or a local (UNIX) socket
	struct AcceptedConnection
	{
		typedef boost::asio::generic::stream_protocol::socket Socket;

		std::shared_ptr<Socket> SocketPtr; // nullptr on error
		std::string Peer; // printable remote address, empty on error
		boost::asio::ip::tcp::endpoint RemoteEndpoint; // meaningful for TCP only
		bool IsLocal = false;
	};

	// Acceptor for TCP or local (UNIX) stream sockets
	class Acceptor
	{
		public:

			typedef std::function<void (const boost::system::error_code&, AcceptedConnection)> AcceptHandler;

			Acceptor (boost::asio::io_context& service): m_Service (service) {}
			virtual ~Acceptor () {}

			virtual void Start () = 0; // bind and listen
			virtual void Stop () = 0;
			virtual bool IsLocal () const = 0;
			virtual std::string GetLocalEndpointStr () const = 0;

			void AsyncAccept (AcceptHandler handler) { DoAccept (std::move (handler)); }

		protected:

			virtual void DoAccept (AcceptHandler handler) = 0;

			boost::asio::io_context& m_Service;
	};

	class TCPAcceptor: public Acceptor
	{
		public:

			TCPAcceptor (boost::asio::io_context& service, const boost::asio::ip::tcp::endpoint& endpoint):
				Acceptor (service), m_Endpoint (endpoint), m_Acceptor (service) {}

			void Start () override
			{
				m_Acceptor.open (m_Endpoint.protocol ());
				m_Acceptor.bind (m_Endpoint);
				// update the endpoint in case the port was set to zero
				m_Endpoint = m_Acceptor.local_endpoint ();
				m_Acceptor.listen ();
			}

			void Stop () override
			{
				boost::system::error_code ignored;
				m_Acceptor.close (ignored);
			}

			bool IsLocal () const override { return false; }

			std::string GetLocalEndpointStr () const override
			{
				boost::system::error_code ec;
				auto ep = m_Acceptor.local_endpoint (ec);
				if (ec) return {};
				return ep.address ().to_string () + ":" + std::to_string (ep.port ());
			}

		private:

			void DoAccept (AcceptHandler handler) override
			{
				auto newSocket = std::make_shared<boost::asio::ip::tcp::socket> (m_Service);
				m_Acceptor.async_accept (*newSocket,
					[newSocket, handler = std::move (handler)](const boost::system::error_code& ecode)
					{
						AcceptedConnection conn;
						if (!ecode)
						{
							boost::system::error_code ec;
							conn.RemoteEndpoint = newSocket->remote_endpoint (ec);
							if (ec)
							{
								// propagate remote_endpoint error
								handler (ec, std::move (conn));
								return;
							}
							conn.Peer = conn.RemoteEndpoint.address ().to_string () + ":" + std::to_string (conn.RemoteEndpoint.port ());
							conn.SocketPtr = std::make_shared<AcceptedConnection::Socket> (std::move (*newSocket));
						}
						handler (ecode, std::move (conn));
					});
			}

		private:

			boost::asio::ip::tcp::endpoint m_Endpoint;
			boost::asio::ip::tcp::acceptor m_Acceptor;
	};

#if defined(BOOST_ASIO_HAS_LOCAL_SOCKETS)
	class LocalAcceptor: public Acceptor
	{
		public:

			LocalAcceptor (boost::asio::io_context& service, const std::string& path):
				Acceptor (service), m_Path (path), m_Acceptor (service)
			{
				// sockaddr_un::sun_path is 108 bytes including the terminating NUL
				if (m_Path.size () > MAX_LOCAL_SOCKET_PATH_LENGTH)
					throw std::runtime_error ("Local socket path '" + m_Path + "' is too long: maximum is " +
						std::to_string (MAX_LOCAL_SOCKET_PATH_LENGTH) + " bytes");
				try
				{
					m_Endpoint = boost::asio::local::stream_protocol::endpoint (m_Path);
				}
				catch (const boost::system::system_error& ex)
				{
					throw std::runtime_error ("Local socket path '" + m_Path + "' is not valid: " + ex.what ());
				}
			}

			void Start () override
			{
				boost::system::error_code ec;
				bool bound = false;
				for (int attempt = 0; attempt < 5 && !m_IsBound; attempt++)
				{
					m_Acceptor.open (m_Endpoint.protocol (), ec);
					if (ec) break;
					m_Acceptor.bind (m_Endpoint, ec);
					if (ec)
					{
						boost::system::error_code ignored;
						m_Acceptor.close (ignored);
						if (ec != boost::asio::error::address_in_use)
							break;
						if (attempt == 0)
						{
							// Distinguish a live bridge from a stale socket file
							boost::asio::local::stream_protocol::socket probe (m_Service);
							boost::system::error_code probeError;
							probe.connect (m_Endpoint, probeError);
							boost::system::error_code ignored;
							probe.close (ignored);
							if (!probeError)
								throw std::runtime_error ("Local socket " + m_Path + " is already in use");
						}
						// The previous process might also still be shutting down
						std::error_code fsError;
						RemoveLocalSocketFile (m_Path, fsError);
						if (fsError)
						{
							if (fsError == std::errc::not_a_socket)
								throw std::runtime_error ("Local socket path " + m_Path + " exists and is not a socket");
							throw std::runtime_error ("Cannot remove stale local socket " + m_Path + ": " + fsError.message ());
						}
						if (attempt == 0)
							LogPrint (eLogWarning, "LocalAcceptor: Removing stale local socket ", m_Path);
						std::this_thread::sleep_for (std::chrono::milliseconds (200));
						continue;
					}
					bound = true;
					m_Acceptor.listen (boost::asio::socket_base::max_listen_connections, ec);
					if (!ec)
						m_IsBound = true;
					else
					{
						boost::system::error_code ignored;
						m_Acceptor.close (ignored);
					}
					break;
				}
				if (!m_IsBound)
				{
					if (bound)
					{
						std::error_code fsError;
						RemoveLocalSocketFile (m_Path, fsError);
					}
					if (ec == boost::asio::error::address_family_not_supported || ec == boost::asio::error::operation_not_supported)
						throw std::runtime_error (GetLocalSocketsUnsupportedMessage ());
					throw boost::system::system_error (ec, "Cannot bind local socket " + m_Path);
				}
			}

			void Stop () override
			{
				boost::system::error_code ignored;
				m_Acceptor.close (ignored);
				if (m_IsBound)
				{
					std::error_code fsError;
					RemoveLocalSocketFile (m_Path, fsError);
					if (fsError == std::errc::not_a_socket)
						LogPrint (eLogError, "LocalAcceptor: Refusing to remove ", m_Path, ": not a local socket");
					else if (fsError)
						LogPrint (eLogError, "LocalAcceptor: Can't remove local socket ", m_Path, ": ", fsError.message ());
					m_IsBound = false;
				}
			}

			bool IsLocal () const override { return true; }

			std::string GetLocalEndpointStr () const override { return m_Path; }

		private:

			void DoAccept (AcceptHandler handler) override
			{
				auto newSocket = std::make_shared<boost::asio::local::stream_protocol::socket> (m_Service);
				m_Acceptor.async_accept (*newSocket,
					[this, newSocket, handler = std::move (handler)](const boost::system::error_code& ecode)
					{
						AcceptedConnection conn;
						if (!ecode)
						{
							conn.IsLocal = true;
							conn.Peer = "unix:" + m_Path;
							conn.SocketPtr = std::make_shared<AcceptedConnection::Socket> (std::move (*newSocket));
						}
						handler (ecode, std::move (conn));
					});
			}

		private:

			static constexpr size_t MAX_LOCAL_SOCKET_PATH_LENGTH = 107;

			std::string m_Path;
			boost::asio::local::stream_protocol::endpoint m_Endpoint;
			boost::asio::local::stream_protocol::acceptor m_Acceptor;
			bool m_IsBound = false;
	};
#endif
}
}

#endif
