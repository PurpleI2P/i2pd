// A RouterInfo requested while a frame is in flight must be sent once after that frame,
// and must not keep queued I2NP messages from being sent.
// Built with -fno-access-control to put a session into the data phase without a handshake.
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <list>
#include "api.h"
#include "I2NPProtocol.h"
#include "NTCP2.h"
#include "Timestamp.h"

#define CHECK(cond) do { if (!(cond)) { \
	fprintf (stderr, "%s:%d: failed: %s (frames sent: %llu, queued: %zu)\n", __FILE__, __LINE__, #cond, \
		(unsigned long long)session->m_SendSequenceNumber, session->m_SendQueue.size ()); return 1; } } while (0)

int main ()
{
	auto dir = std::filesystem::temp_directory_path () / "i2pd-test-ntcp2-routerinfo";
	std::filesystem::create_directories (dir);
	std::string datadir = "--datadir=" + dir.string ();
	char name[] = "test";
	char * args[] = { name, datadir.data () };
	i2p::api::InitI2P (2, args, "test");

	i2p::transport::NTCP2Server server;
	auto& service = server.GetService ();
	auto session = std::make_shared<i2p::transport::NTCP2Session>(server);
	boost::asio::ip::tcp::acceptor acceptor (service, { boost::asio::ip::address_v4::loopback (), 0 });
	session->GetSocket ().connect (acceptor.local_endpoint ());
	auto peer = acceptor.accept ();
	std::vector<uint8_t> received (65536);
	std::function<void ()> drain = [&]()
	{
		peer.async_read_some (boost::asio::buffer (received),
			[&](const boost::system::error_code& ec, size_t) { if (!ec) drain (); });
	};
	drain ();

	uint8_t key[32] = { 1 };
	session->m_SendKey = key;
	session->SetSipKeys (key, key);
	memset (session->m_SendIV.buf, 0, 8);
	session->m_IsEstablished = true;
	session->m_NextRouterInfoResendTime = i2p::util::GetSecondsSinceEpoch () + 1500;

	// RouterInfo while another RouterInfo is in flight
	session->SendRouterInfo ();
	CHECK (session->m_IsSending);
	session->SendRouterInfo ();
	std::list<std::shared_ptr<i2p::I2NPMessage> > msgs { i2p::CreateDeliveryStatusMsg (1) };
	session->SendI2NPMessages (msgs);
	service.run_for (std::chrono::milliseconds (300));
	CHECK (session->m_SendQueue.empty ());
	CHECK (session->m_SendSequenceNumber == 3); // two RouterInfos and one I2NP frame

	// RouterInfo while an I2NP frame is in flight
	msgs.push_back (i2p::CreateDeliveryStatusMsg (2));
	session->SendI2NPMessages (msgs);
	session->PostI2NPMessages ();
	CHECK (session->m_IsSending);
	session->SendRouterInfo ();
	service.run_for (std::chrono::milliseconds (300));
	CHECK (session->m_SendSequenceNumber == 5);
	CHECK (session->m_NextRouterInfoResendTime > i2p::util::GetSecondsSinceEpoch ());

	std::filesystem::remove_all (dir);
	return 0;
}
