package CCLicenses::Config;

# Values of YOUR application: console > Applications > Integration.
#
# Keep them inside the program. In an editable file (json, .env...) anyone could replace the address
# and the public key, and point the program to a fake server.
# None of them is secret. Never add your seller key here.

use strict;
use warnings;

our $API_URL    = 'https://YOUR-LICENSES-HOST/api/v1/';
our $APP_NAME   = 'YOUR_APP_NAME';
our $OWNER_ID   = 'YOUR_OWNER_ID';
our $PUBLIC_KEY = 'YOUR_PUBLIC_KEY';    # 64 hex characters

# Sent when connecting. "Minimum client build" in App settings can reject old versions.
our $VERSION = '1.0.0';

# Optional TLS pins: base64 SHA-256 of a public key in the certificate chain. Leave it empty to use
# normal certificate checks. If you use it, always add a second backup pin (see README).
our @TLS_PINS = ();

# How often the license is checked again, in seconds. Must stay below 120.
our $CHECK_EVERY = 60;

1;
