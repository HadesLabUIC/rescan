**Setup**
-

Implemented and tested on Ubuntu 16.04 and 20.04 with python3.8. Should work on other debian-based systems as well.
* Clone the repo and `cd` into it
* `$ ./setup.sh`
* When prompted, download the webdriver binaries you need and place them under `./browsers/config/webdrivers`. If you want to do this at a later time, place them at that location in the install directory (e.g. `/usr/local/lib/python3.8/dist-packages/xdriver`)
* Make sure the webdrivers' versions are compatible with the corresponding browsers' version
* Run `./xutils/proxy/mitm/mitmdump` to create the `~/.mitmproxy` dir and add the generated mitmproxy certificate in the browsers' trust stores