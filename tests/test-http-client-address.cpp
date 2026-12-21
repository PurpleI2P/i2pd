#include <cstdio>
#include <string>
#include <boost/asio.hpp>
#include "HTTP.h"

static int failures = 0;

static void Check (const char * peer, const char * forwardedFor, const char * trusted, const std::string& expected)
{
	auto res = i2p::http::GetClientAddress (boost::asio::ip::make_address (peer), forwardedFor, trusted);
	if (res != expected)
	{
		fprintf (stderr, "peer %s, forwarded '%s', trusted '%s': got %s, expected %s\n",
			peer, forwardedFor, trusted, res.c_str (), expected.c_str ());
		failures++;
	}
}

int main ()
{
	// header is ignored unless the peer is a trusted proxy
	Check ("10.0.0.1", "1.2.3.4", "", "10.0.0.1");
	Check ("10.0.0.1", "1.2.3.4", "10.0.0.2", "10.0.0.1");
	// trusted proxy, by address and by network
	Check ("10.0.0.1", "1.2.3.4", "10.0.0.1", "1.2.3.4");
	Check ("172.18.0.5", "1.2.3.4", "127.0.0.1, 172.16.0.0/12", "1.2.3.4");
	Check ("::1", "2001:db8::7", "::1/128", "2001:db8::7");
	// the client can put anything in front, only what the proxies added counts
	Check ("10.0.0.1", "6.6.6.6, 1.2.3.4", "10.0.0.1", "1.2.3.4");
	Check ("10.0.0.1", "6.6.6.6, 1.2.3.4, 10.0.0.2", "10.0.0.0/24", "1.2.3.4");
	// other notations
	Check ("::ffff:10.0.0.1", "1.2.3.4", "10.0.0.1", "1.2.3.4");
	Check ("10.0.0.1", "1.2.3.4:5678", "10.0.0.1", "1.2.3.4");
	Check ("10.0.0.1", "[2001:db8::7]:5678", "10.0.0.1", "2001:db8::7");
	// missing or broken header, broken setting
	Check ("10.0.0.1", "", "10.0.0.1", "10.0.0.1");
	Check ("10.0.0.1", "1.2.3.4, unknown", "10.0.0.1", "10.0.0.1");
	Check ("10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.1");
	Check ("10.0.0.1", "1.2.3.4", "nonsense, 10.0.0.1/99", "10.0.0.1");
	return failures ? 1 : 0;
}
