// Cancel must end a running Bootstrap promptly, whatever it is waiting for
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <string>
#include <thread>
#include <boost/asio.hpp>
#include "Config.h"
#include "Reseed.h"

using namespace std::chrono_literals;

static void CheckCancelled (i2p::data::Reseeder& reseeder, std::future<void>& done, const char * what)
{
	if (done.wait_for (0s) == std::future_status::ready)
	{
		fprintf (stderr, "%s: Bootstrap returned before Cancel\n", what);
		std::_Exit (1);
	}
	reseeder.Cancel ();
	if (done.wait_for (2s) != std::future_status::ready)
	{
		fprintf (stderr, "%s: Bootstrap still runs 2 seconds after Cancel\n", what);
		std::_Exit (1);
	}
}

int main ()
{
	boost::asio::io_context service;
	boost::asio::ip::tcp::acceptor silent (service, { boost::asio::ip::address_v4::loopback (), 0 });

	std::string name = "test", urls = "--reseed.urls=https://reseed.invalid/",
		proxy = "--reseed.proxy=http://127.0.0.1:" + std::to_string (silent.local_endpoint ().port ());
	char * args[] = { name.data (), urls.data (), proxy.data () };
	i2p::config::Init ();
	i2p::config::ParseCmdline (3, args, true);
	i2p::config::Finalize ();

	{
		// server accepts the connection and never answers
		i2p::data::Reseeder reseeder;
		auto done = std::async (std::launch::async, [&]() { reseeder.Bootstrap (); });
		auto connection = silent.accept ();
		std::this_thread::sleep_for (100ms);
		CheckCancelled (reseeder, done, "silent server");
	}
	silent.close ();
	{
		// all servers failed, waiting for the next round
		i2p::data::Reseeder reseeder;
		auto done = std::async (std::launch::async, [&]() { reseeder.Bootstrap (); });
		std::this_thread::sleep_for (500ms);
		CheckCancelled (reseeder, done, "waiting for retry");
	}
	return 0;
}
