#!/usr/bin/python3

from selenium.webdriver.remote.webdriver import WebDriver
from selenium.webdriver import Chrome, Firefox
from selenium.webdriver.remote.webelement import WebElement
from selenium.webdriver.remote.command import Command
from selenium.common.exceptions import *
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.common.action_chains import ActionChains
from urllib3.exceptions import ProtocolError, NewConnectionError, MaxRetryError

from xdriver.xutils.URLUtils import URLUtils
from xdriver.xutils.Logger import Logger
from xdriver.xutils.Regexes import Regexes
from xdriver.xutils.Misc import *
from xdriver.xutils.Exceptions import *
from xdriver.xutils.proxy.ProxyWrapper import ProxyWrapper

from xdriver.xutils.forms import Form

from time import time, sleep
from pyvirtualdisplay import Display
import re
import os, gc
import json
import psutil
import signal
import shutil
import traceback
from copy import deepcopy

from datetime import datetime

CHROME = "chrome"
OPERA = "opera"
FIREFOX = "firefox"

class XDriver(Chrome, Firefox):
	_caller_prefix = "XDriver"
	_forbidden_paths = ["/", "/home", "~/Desktop"]

	_abs_path = os.path.dirname(os.path.abspath(__file__))
	_abs_profiles_path = "/tmp"

	_compatible_browsers = [
		CHROME,
		FIREFOX,
		OPERA
	]

	_browser_instance_type = None

	_recoverable_crashes = ["chrome not reachable", "page crash", "Timed out receiving message from renderer", "decode response from marionette", "invalid session id"]


	''' Configuration options for XDriver. Should always be set before booting the browser.
		For anything that is `enabled : True` and no other specific changes are made, XDriver's defaults will be used '''
	_base_config = {
		"browser" : { # High-level browser options. These will be translated to actual browser-specific options by the selected subclass
			"enabled" : True, # If False, don't use any command line arguments in browser (other than proxy/tor stuff, if enabled)
			"no_ssl_errors" : True, # Supress browser-level SSL errors
			"disable_notifications" : True, # Disable push notifications
			"maximized" : True, # Start browser window maximized
			"no_default_browser_check" : True, # Prevent popup to make browser the default (if this is a fresh instance)
			"disable_cache" : True, # Disable all possible levels of cache
			"no_alerts" : True, # Accept all alerts by default
			"profile" : None, # Use specific profile. If None, a temporary new one will be generated
			"headless" : False, # Start headless
			"virtual" : False, # Use vrtual display
			"extensions" : [], # List of extensions to use. Give the absolute path for each one
			"vpn" : False # Opera built-in VPN -- Not currently supported
		},
		"proxy" : { # User custom proxy
			"enabled" : False,
			"scheme" : "http",
			"host" : "127.0.0.1",
			"port" : None, # This is required
		},
		"internal_proxy" : { # This is for the proxy used for internal functionality (e.g. extract redirection flows etc.). No methods are exposed to control this,
		# so if you mess with this, make sure you know what you're doing
			"enabled" : False,
			"scheme" : "http",
			"host" : "127.0.0.1",
			"port" : None, # If None and proxy is enabled, the port will be reserved dynamically
			"strip_media" : True
		},
		"tor" : {
			"enabled" : False,
			"scheme" : "socks5",
			"host" : "127.0.0.1",
			"port" : 9050,
			"ctrl_port" : 9051
		},
		"xdriver" : { # High-level XDriver/Selenium specific options
			"max_retries" : 10, # How many times to retry an operation by default, before giving up
			"timeout" : 120, # Page load timeout in seconds
			"heartbeat_url" : "http://google.com", # Used when booting the browser for a dummy request, to make sure everything works. Choose something that is generally responsive.
			"max_boot_retries" : 3,
			"scripts" : "",
			"scripts_after_load" : "XDRIVER_AFTER_LOAD_LIB_SETUP = true;", # Default test variable to check if after page load JS lib is setup
			"mutations" : False, # -- ReScan
			"xhr" : False, # -- ReScan
			"events" : False # -- ReScan
		}
	}

	_all_children_proc = set()
	_subprocesses = set(["mitmdump", "Xvfb"]) # XDriver's subprocesses (depending on configuration). Browser process will be handled by undelrying Selenium code
	
	_scripts_file = os.path.join(_abs_path, "js/scripts.js") # Main JS lib needed by XDriver
	with open(_scripts_file, "r") as fp:
		_base_config["xdriver"]["scripts"] += fp.read()
	_original_config = deepcopy(_base_config) # Maintain a stable copy of the default, base config to use after setting up individual instances

	_mutations_js_file = os.path.join(_abs_path, "js/mutation.js") # MutationObserver JS -- ReScan
	_jak_dir = "js/jak"
	# _jak_lib_files = [os.path.join(_abs_path, "%s/%s" % (_jak_dir, jsfile)) for jsfile in os.listdir(os.path.join(_abs_path, _jak_dir)) if jsfile.endswith(".js")]
	_jak_lib_files = []
	for jsfile in os.listdir(os.path.join(_abs_path, _jak_dir)): # -- ReScan
		if not jsfile.endswith(".js"): continue
		_jak_lib_files.append(os.path.join(_abs_path, "%s/%s" % (_jak_dir, jsfile)))

	@classmethod
	def get_config(cls):
		return cls._base_config
	@classmethod
	def set_config(cls, config): # Set XDriver config directly, if you don't want to call a bunch of methods
		cls._base_config.update(config) # Update the config (not complete overwrite). We want to maintain the main structure and only pass the user defined options

	@classmethod
	def restore_base_config(cls):
		XDriver._base_config = deepcopy(XDriver._original_config)

	@classmethod
	def _set_config_enabled(cls, feature, enabled):
		if feature not in cls._base_config:
			raise XDriverException("Unknown configuration option: %s" % feature, caller_prefix = XDriver._caller_prefix)
		cls._base_config[feature]["enabled"] = enabled
		if not enabled: # IF disabling the feature, we need to turn off all options
			for option in cls._base_config[feature]:
				cls._base_config[feature][option] = False

	@classmethod
	def _set_config_options(cls, feature, **kwargs):
		cls._set_config_enabled(feature, True)
		for param in kwargs: # Only update with given values. If any of them is not provided, use the default
			if param in cls._base_config[feature]: cls._base_config[feature][param] = kwargs[param]

	@classmethod
	def enable_browser_args(cls, **kwargs):
		cls._set_config_options("browser", **kwargs)
	@classmethod
	def enable_extensions(cls, extensions):
		cls._base_config["browser"]["enabled"] = True
		cls._base_config["browser"]["extensions"].extend(extensions)
	@classmethod
	def enable_internal_proxy(cls, **kwargs):
		cls._set_config_options("internal_proxy", **kwargs)
	@classmethod
	def enable_proxy(cls, **kwargs):
		cls._set_config_options("proxy", **kwargs)
	@classmethod
	def enable_tor(cls, **kwargs):
		cls._set_config_options("tor", **kwargs)

	@classmethod
	def disable_browser_args(cls):
		cls._set_config_enabled("browser", False)
	@classmethod
	def disable_internal_proxy(cls):
		cls._set_config_enabled("internal_proxy", False)
	@classmethod
	def disable_proxy(cls):
		cls._set_config_enabled("proxy", False)
	@classmethod
	def disable_tor(cls):
		cls._set_config_enabled("tor", False)

	@classmethod
	def set_verbose(cls, verbose = True):
		Logger.set_verbose(verbose)

	@classmethod
	def set_timeout(cls, timeout):
		cls._base_config["xdriver"]["timeout"] = timeout
	@classmethod
	def set_max_retries(cls, max_retries):
		cls._base_config["xdriver"]["max_retries"] = max_retries
	@classmethod
	def set_heartbeat_url(cls, heartbeat_url):
		cls._base_config["xdriver"]["heartbeat_url"] = heartbeat_url
	@classmethod
	def enable_mutation_observer(cls): # -- ReScan
		cls._base_config["xdriver"]["mutations"] = True
	@classmethod
	def enable_xhr_capture(cls): # -- ReScan
		cls._base_config["xdriver"]["xhr"] = True
	@classmethod
	def enable_events_capture(cls): # -- ReScan
		cls._base_config["xdriver"]["events"] = True
	''' Load the list of JS files (absolute paths), to be evaluated on each new document (before anything else)
	'''
	@classmethod
	def set_scripts(cls, scripts_list):
		for script in scripts_list:
			with open(script, "r") as fp:
				XDriver._base_config["xdriver"]["scripts"] += "\n\n" + fp.read() # Append JS
	''' Load the list of JS files (absolute paths), to be evaluated on each new document (after loading the page)
	'''
	@classmethod
	def set_scripts_after_load(cls, scripts_list):
		for script in scripts_list:
			with open(script, "r") as fp:
				XDriver._base_config["xdriver"]["scripts_after_load"] += "\n\n" + fp.read() # Append JS

	@classmethod
	def boot(cls, **kwargs):
		for arg in kwargs:
			if kwargs[arg] and arg in XDriver._compatible_browsers:
				XDriver._browser_instance_type = arg
				break
		if not XDriver._browser_instance_type:
			raise XDriverException("Need to specify a browser [%s = True]" % "|".join(XDriver._compatible_browsers), caller_prefix = XDriver._caller_prefix)

		if XDriver._base_config["tor"]["enabled"] and XDriver._base_config["proxy"]["enabled"]:
			Logger.spit("Custom proxy and TOR are both enabled. You must configure your proxy to route everything through your TOR endpoint.", warning = True, caller_prefix = XDriver._caller_prefix)
		elif XDriver._base_config["tor"]["enabled"] and XDriver._base_config["internal_proxy"]["enabled"]:
			Logger.spit("TOR and internal proxy are both enabled. Not implemented yet; TOR will be disabled.", warning = True, caller_prefix = XDriver._caller_prefix)
			XDriver.disable_tor()

		from xdriver.browsers.CXDriver import CXDriver
		from xdriver.browsers.FXDriver import FXDriver
		from xdriver.browsers.OXDriver import OXDriver

		if XDriver._base_config["browser"]["enabled"] and XDriver._base_config["browser"]["vpn"]:
			if XDriver._browser_instance_type != OPERA:
				Logger.spit("Built-in VPN is only supported by Opera. You are using: %s" % XDriver._browser_instance_type, warning = True, caller_prefix = XDriver._caller_prefix)
				XDriver._base_config["browser"]["vpn"] = False # disable it
			else:
				Logger.spit("Opera's built-in VPN is not currently supported", warning = True, caller_prefix = XDriver._caller_prefix)

		if XDriver._base_config["xdriver"]["mutations"]: # Need the mutation observer to be setup after each page load, so it can hook on the document's body -- ReScan
			XDriver.set_scripts_after_load([XDriver._mutations_js_file])
		if XDriver._base_config["xdriver"]["xhr"] or XDriver._base_config["xdriver"]["events"]: # All jAk scripts must be loaded on each new document before anything else -- ReScan
			XDriver.set_scripts(XDriver._jak_lib_files)

		constructor = None
		if XDriver._browser_instance_type == CHROME:
			constructor = CXDriver
		elif XDriver._browser_instance_type == FIREFOX:
			constructor = FXDriver
		elif XDriver._browser_instance_type == OPERA:
			constructor = OXDriver

		boot_retries = 0
		while boot_retries < XDriver._base_config["xdriver"]["max_boot_retries"]:
			try:
				driver = constructor(refs = kwargs.pop("refs", {}), redirects = kwargs.pop("redirects", {}), retries = kwargs.pop("retries", {}), proxy_config = kwargs.pop("proxy_config", None))
				driver._config = deepcopy(XDriver._base_config) # Keep used config for reboots and crash recoveries
				if not driver.heartbeat():
					Logger.spit("Driver (or its proxy) is not working properly", warning = True, caller_prefix = XDriver._caller_prefix)
					driver.quit() # Clean exit
					raise XDriverException("Driver (or its proxy) is not working properly", caller_prefix = XDriver._caller_prefix)
			except Exception as ex:
				Logger.spit("Error while starting XDriver.", error = True, caller_prefix = XDriver._caller_prefix)
				raise
				boot_retries += 1
				if boot_retries < XDriver._base_config["xdriver"]["max_boot_retries"]:
					Logger.spit("Retrying..", caller_prefix = XDriver._caller_prefix)
					continue
				XDriver.restore_base_config()
				return False # Max retries exceeded, abort
			
			Logger.spit("Browser booted!", caller_prefix = XDriver._caller_prefix)
			XDriver.restore_base_config() # Restore base config so other instances can be created and configured (differently)

			if driver._config["browser"]["vpn"]:
				driver.enable_vpn()

			XDriver._browser_instance_type = None # Reset
			return driver

	def __init__(self, *args, **kwargs):
		''' A dictionary used to store key value pairs of the form: "<WebElement Object>" : (method, *args, **kwargs, element_idx, return_length).
		Whenever a 'find_element_by_*' method is called, the final 'find_element(...)' equivalent will be stored as the value (with its args
		and possible kwargs), together with the reference of the WebElement to be returned (if found) as the key. If a StaleElementReferenceException
		or NoSuchElementException is later raised on that specific element, XDriver will re-invoke that method and try to refetch the element in question.
		
		Same applies for 'find_elements_by_*' methods, but in this case the underlying 'find_elements(...)' will also simulate a 'find_element_by_css_selector'
		on each element in the returned list (which is what will be stored in this dict). This way, upon a StaleElementReferenceException, the stale object
		will be restored with the correct instance, otherwise, if we stored the whole list of elements and the actual 'find_elements' method, in case the
		returned list of elements does not match the length of the previously returned list, the exception should be raised, since we woudln't be sure about which
		element is the correct one. '''
		self._REFS = kwargs.get("refs", {})

		''' A dictionary used to store key value pairs of the form: "http://example.com" : <WebElement Object>.
		    Whenever a `get` method is invoked, the given URL will be stored as the key and the landing page's <html> WebElement will be stored as the value.
		    The caller can then ask if the driver has been redirected from the specified URL and the stored WebElement will be checked for staleness.
		    If the landing URL differs from the given URL, it will also be stored a a separate entry  '''
		self._REDIRECTS = kwargs.get("redirects", {})

		''' Retry mode for invoked operations. Each method should have its own counter so they don't get mixed up
		'''
		self._RETRIES = kwargs.get("retries", {})

		self._browser_type = XDriver._browser_instance_type

		from xdriver.browsers.CXDriver import CXDriver # Limited scope imports
		from xdriver.browsers.FXDriver import FXDriver
		from xdriver.browsers.OXDriver import OXDriver

		if isinstance(self, CXDriver) or isinstance(self, OXDriver): # Chrome, Opera
			Chrome.__init__(self, executable_path = kwargs.get("executable_path"), chrome_options = kwargs.get("chrome_options"))
		elif isinstance(self, FXDriver): # Firefox
			Firefox.__init__(self, executable_path = kwargs.get("executable_path"), firefox_profile = kwargs.get("firefox_profile"), options = kwargs.get("options"))

		self._children_proc = set([child for child in psutil.Process(os.getpid()).children(recursive = True) if child not in XDriver._all_children_proc]) # Used later to clean exit
		XDriver._all_children_proc = XDriver._all_children_proc.union(self._children_proc)

	def get_profile(self):
		return self._profile

	def force_cookies(self, rules = {}, enabled = True):
		if not self._proxy:
			raise XDriverException("Cannot force cookies. \"internal_proxy\" option must be enabled.", caller_prefix = XDriver._caller_prefix)
		self._proxy.force_cookies(rules = rules, enabled = enabled)
	
	def get_redirection_flow(self, url, html = False, strict_query = False):
		if not self._proxy:
			raise XDriverException("Cannot get HTTP redirection flow. \"internal_proxy\" option must be enabled.", caller_prefix = XDriver._caller_prefix)
		self._proxy.redirection_mode(url, html = html, strict_query = strict_query)
		self.get(url)
		return self._proxy.get_redirection_flow()

	def spoof_headers(self, headers = None, domain_headers = None, reset = False, enabled = True):
		if not self._proxy:
			raise XDriverException("Cannot spoof headers. \"internal_proxy\" option must be enabled.", caller_prefix = XDriver._caller_prefix)
		self._proxy.spoof_headers(headers = headers, domain_headers = domain_headers, reset = reset, enabled = enabled)

	def tamper_request(self, url, tamper = {}, update = False, strict = False, conservative = False, enabled = True): # -- ReScan
		if not self._proxy:
			raise XDriverException("Cannot tamper request. \"internal_proxy\" option must be enabled.", caller_prefix = XDriver._caller_prefix)
		self._proxy.tamper_mode(url, tamper = tamper, update = update, strict = strict, conservative = conservative, enabled = enabled)

	def capture_mode(self): # -- ReScan
		if not self._proxy:
			raise XDriverException("Cannot capture HTTP messages. \"internal_proxy\" option must be enabled.", caller_prefix = XDriver._caller_prefix)
		self._proxy.capture_mode(enabled = True)
	def get_captured_http(self): # -- ReScan
		return self._proxy.get_captured_messages()

	''' Auxiliary method to easily run a task (`task_func`) in different browser setups. If no `drivers` list is given, all supported browsers will be used
		with default configurations. This can be further tuned to exclude one of the supported browsers by setting it to False in the `browsers` param. If the
		user wants to fine-tune the configuration of each browser instance under test, they should configure and boot each one before calling this method and
		pass the `drivers` list in the form: [{"browser" : str("browser name/unique ID"), "driver" : <XDriver instance>}, ...].
		The `task_func` function should always accept an XDriver instance as the first argument.
		If intructed to `quit` each instance will immediately shutdown after completing the task. 
		The results are formated as a dict, of the form {"browser name/unique ID" : {"driver" : <XDriver instance>, "ret" : <task_func's return value>}, ...}  '''
	@classmethod
	def cross_browser_run(cls, task_func, *args, **kwargs):
		drivers = kwargs.pop("drivers", [])
		browsers = kwargs.pop("browsers", {"chrome" : True, "firefox" : True, "opera" : True})
		quit = kwargs.pop("quit", True)

		if not drivers: # If no booted drivers are provided, default to check all supported browsers w/ default configs
			for browser in browsers:
				if not browsers[browser]: # Except if explicitly disabled
					continue
				Logger.spit("Booting %s" % browser, caller_prefix = XDriver._caller_prefix)
				driver = XDriver.boot(chrome = browser == CHROME, opera = browser == OPERA, firefox = browser == FIREFOX)
				drivers.append({"browser" : browser, "driver" : driver})

		results = {}
		for driver in drivers:
			ret = task_func(driver["driver"], browser = driver["browser"], *args, **kwargs)
			results[driver["browser"]] = {"driver" : driver["driver"], "ret" : ret}
			if quit:
				driver["driver"].quit()

		return results

	def enter_retry(self, method, max_retries = 10):
		retries, max_retries = self._RETRIES.get(method, [0, max_retries]) # Necessary so nested `_invokes` of the same method won't reset the retry counter
		self._RETRIES[method] = [retries, max_retries]
		if retries <= max_retries:
			return True
		return False

	def exit_retry(self, method):
		self._RETRIES.pop(method, None) # Only need to pop the method name

	''' Quit browser, stop virtual display if used, kill child processes (should only be the proxy, if used),
		clear StaleElement handling refs and delete profile if instructed '''
	def quit(self, clear_refs = True, delete_profile = True, delete_proxy_config = True):
		try:
			super(XDriver, self).quit() # First quit and then delete the temp profile, otherwise the browser will re-create it
		except Exception as ex:
			Logger.spit("Exception while quiting browser", warning = True, caller_prefix = self._caller_prefix)
			Logger.spit("%s" % stringify_exception(ex), warning = True, caller_prefix = self._caller_prefix)
		finally:
			if self._virtual_display: # Make sure Xvfb subprocess exits gracefully
				self._virtual_display.stop()
			self._kill_child_processes() # No more grace

		if clear_refs:
			self.clear_refs() # Clear StaleElement handling references

		if delete_proxy_config and self._config["internal_proxy"]["enabled"]:
			self._proxy.remove_config()

		if delete_profile:
			if self._profile in XDriver._forbidden_paths:
				# Logger.spit("Are you nuts? You were about to delete %s" % self._profile, warning = True, caller_prefix = self._caller_prefix)
				raise XDriverException("Forbidden custom profile: %s" % self._profile, caller_prefix = self._caller_prefix)
			try:
				shutil.rmtree(self._profile, ignore_errors = True)
			except Exception as ex:
				Logger.spit("Could not delete custom chrome profile: %s" % self._profile, warning = True, caller_prefix = self._caller_prefix)
				Logger.spit("%s" % stringify_exception(ex), warning = True, caller_prefix = self._caller_prefix)

	def _kill_child_processes(self): # What it says
		killed = set()
		if not hasattr(self, "_children_proc"):
			Logger.spit("XDriver instance has no child processes...", debug = True, caller_prefix = XDriver._caller_prefix)
			return
		for child in self._children_proc:
			try:
				if not any([subproc in child.name() for subproc in XDriver._subprocesses]): # Don't kill anything other than the specified subprocesses
					continue
				killed.add(child.name())
				# We want to send a SIGINT to the mitmdump subprocess, since SIGKIILL-ing it leaves unclean directories in /tmp
				if 'mitmdump' in child.name():
					child.send_signal(signal.SIGINT)
				else:
					child.kill()
			except Exception as ex:
				pass
		Logger.spit("Killed (%s): %s" % (len(killed), str(killed)), debug = True, caller_prefix = XDriver._caller_prefix)

	''' Used to clean up any references, i.e. object refernces, redirection nad method retries dictionaries, )held by the XDriver instance and reduce the memory footprint.
		This should be explicitly called by the user, depending on the use case, e.g. after finishing the processing of each page, if suitable. -- ReScan'''
	def clear_state(self):
		del self._REFS
		del self._REDIRECTS
		del self._RETRIES
		gc.collect()

		self._REFS = {}
		self._REDIRECTS = {}
		self._RETRIES = {}

	''' Make sure the browser (and its proxy) is working properly
	'''
	def heartbeat(self):
		try:
			# Apparently the driver sometimes needs a dummy operation to boot, otherwise the heartbeat might fail consecutively.
			# Need to investigate this more and find a more elegant workaround
			scr_filename = "/tmp/scr_%s.png" % uuid()
			self.save_screenshot(scr_filename)
			os.remove(scr_filename) # remove screenshot file if booted
			self.set_page_load_timeout(20)
			super(XDriver, self).get(XDriver._base_config["xdriver"]["heartbeat_url"]) # Do not `_invoke` it, we want to see the exception if raised
			self.set_page_load_timeout(XDriver._base_config["xdriver"]["timeout"]) # restore page load timeout after successful heartbeat
			return True
		except TimeoutException as ex:
			return False

	# Custom method invoker to globally handle any exceptions that come up
	def _invoke(self, method, *args, **kwargs):
		original_kwargs = dict(kwargs) # In case we re-_invoke it, we need the original kwargs
		exception = None
		ret_val = None
		try:
			if kwargs.pop("retry", True): # By default, retry all methods if possible, otherwise explicitly requested
				self.enter_retry(method, max_retries = kwargs.pop("max_retries", self._config["xdriver"]["max_retries"]))
			web_element = kwargs.pop("webelement", None)
			ret_val = method(*args, **kwargs)
			if method == super(XDriver, self).get: ret_val = True # Need to explicitly set the ret value for WebDriver's get
			self.exit_retry(method) # The operation completed, no need to keep the retry counter
			return ret_val
		except UnexpectedAlertPresentException as ex:
			self._invoke_exception_handler(self._UnexpectedAlertPresentException_handler)
			ret_val = False
		except (InvalidSwitchToTargetException, NoSuchFrameException, NoSuchWindowException) as ex:
			if len(self.window_handles()) == 0: # If no windows remain for some reason, raise it
				raise
			self.switch_to_default_content() # Return to the default handle
			ret_val = False
		except (InvalidSelectorException) as ex:
			ret_val = False
		except (InvalidElementStateException, ElementNotSelectableException, ElementNotVisibleException, MoveTargetOutOfBoundsException) as ex:
			ret_val = False # No need to retry the operation since these won't change
		except NoSuchElementException: ## Experimental ##
			ret_val = False
		except (StaleElementReferenceException, NoSuchElementException) as ex:
			# Check _REFS for given WebElement.
			if not self._invoke_exception_handler(self._StaleElementReference_handler, web_element):
				raise
			ret_val = False
		except ProtocolError:
			ret_val = False
		except (TimeoutException, WebDriverException, NewConnectionError, InvalidSessionIdException, MaxRetryError, ErrorInResponseException, RemoteDriverServerException, InvalidCookieDomainException, UnableToSetCookieException, ImeNotAvailableException, ImeActivationFailedException) as ex:
			str_ex = stringify_exception(ex)
			exception = ex
			Logger.spit("Core Selenium exception [%s] for method: %s" % (str_ex, str(method)), warning = True, caller_prefix = self._caller_prefix)
			if "has already been declared" in str_ex: # User called setup_page_scripts when scrips were already loaded; no need to retry or raise anything
				ret_val = True
			elif ex is TimeoutException or any([crash in str_ex for crash in self._recoverable_crashes]):
				# Reboot browser, maintain state and retry the operation
				if not self._invoke_exception_handler(self._TimeoutException_handler):
					raise
				if method != super(XDriver, self).get: self.get(self._last_url) # If it was `get`, it will be retried later on. For anything else, we need to manually go back to the last known URL
				ret_val = False
			else:
				# The JS script setup we did on page load got screwed over by an async page load
				if "is not defined" in str_ex:
					Logger.spit("Will re-setup JS after load", debug = True, caller_prefix = self._caller_prefix)
					print(self._current_url())
					print(self._last_url)
					raise
					self.setup_page_scripts()
				else:
					raise
		retries, max_retries = self._RETRIES.get(method, [None, None])
		# If we are not in retry mode OR if the retries have exceeded the threshold, either return a default value (if set) or raise the exception to the caller
		if method not in self._RETRIES or retries >= max_retries:
			self.exit_retry(method)
			if ret_val != None: # If a return value has been set, return it instead of raising the exception
				return ret_val
			raise exception # These are considered fatal

		# About to re-invoke method. Increment retry counter
		self._RETRIES[method][0] += 1
		return self._invoke(method, *args, **original_kwargs)

	# Exception handler invoker
	def _invoke_exception_handler(self, handler, *args, **kwargs):
		try:
			return handler(*args, **kwargs)
		except UnexpectedAlertPresentException:
			self._invoke_exception_handler(self._UnexpectedAlertPresentException_handler)
		except NoAlertPresentException: # This was raised during the _UnexpectedAlertPresentException_handler call.
			# self.execute_script("window.alert = null;")
			self.execute_script("xdriver_captured_alerts = Array(); window.alert = function() { xdriver_captured_alerts.push(arguments[0]) };")
		except TimeoutException:
			return False

	''' The caller must explicitly call this when the stored references are no longer needed (e.g. when starting to evaluate a different domain)
	'''
	def clear_refs(self):
		self._REFS = {}

	### Exception handlers ###
	'''
	'''
	def _StaleElementReference_handler(self, webelement):
		Logger.spit("Handling StaleElementReferenceException", debug = True, caller_prefix = self._caller_prefix)
		element_ref = id(webelement)
		if element_ref not in self._REFS:
			Logger.spit("Stale WebElement not seen before ", warning = True, caller_prefix = self._caller_prefix)
			return False
		method, args, kwargs = self._REFS[element_ref]
		kwargs["timeout"] = 3 # add some max timeout
		new_element = method(*args, **kwargs) # refetch element
		if not new_element: # The element is not in the DOM, it's not just stale
			Logger.spit("Element could not be refetched ", warning = True, caller_prefix = self._caller_prefix)
			Logger.spit("%s" % str(self._REFS[element_ref]), warning = True, caller_prefix = self._caller_prefix)
			return False

		webelement.__dict__.update(new_element.__dict__) # Transparently update old webelement's reference
		return True

	''' If a timeout occurs we need to restore the browser instance, since the chromedriver is unresponsive to any interaction with the page.
		Interestingly, `webdriver.quit` and a few other non-page specific commands work fine. '''
	def _TimeoutException_handler(self):
		Logger.spit("Handling browser crash. Will try to restore XDriver.", warning = True, caller_prefix = self._caller_prefix)
		self.reboot(clear_refs = False, delete_profile = False, delete_proxy_config = False) # We don't want to clear the _REFS, delete the profile or the proxy config
		return True

	''' Switch to the alert, dismiss it, override alert func to null and switch back to page
	'''
	def	_UnexpectedAlertPresentException_handler(self):
		Logger.spit("Handling UnexpectedAlertPresentException", warning = True, caller_prefix = self._caller_prefix)
		scr_filename = "/tmp/screenshot_unexpected_alert.png"
		self.save_screenshot(scr_filename)
		alert = self.switch_to.alert
		alert.accept()
		self.execute_script("xdriver_captured_alerts = Array(); window.alert = function() { xdriver_captured_alerts.push(arguments[0]) };") # Try to prevent the page from popping any more alerts
		self.switch_to.default_content()

	''' Get last attempted alerts/prompt -- ReScan
	'''
	def get_alerts(self):
		return self.exec_script("return xdriver_captured_alerts;")

	''' Reboot browser with new profile. Transparent to callers
	'''
	def reload_profile(self, profile, delete_profile = True):
		Logger.spit("Reloading profile to: %s" % profile, caller_prefix = self._caller_prefix)
		self._config["browser"]["profile"] = profile
		self.reboot(clear_refs = False, delete_profile = delete_profile, delete_proxy_config = False) # Don't clear `_REFS`, but delete old profile if instructed; keep proxy config
		self.get(self._last_url) # Maybe this is not necessary

	''' Graceful exit browser and reboot with appropriate settings (i.e. same proxy port, virtual display, same or different profile)
	'''
	def reboot(self, clear_refs = False, delete_profile = False, delete_proxy_config = False):
		Logger.spit("Rebooting browser..", warning = True, caller_prefix = self._caller_prefix)
		self.quit(clear_refs = clear_refs, delete_profile = delete_profile, delete_proxy_config = delete_proxy_config) # graceful exit (if possible)

		XDriver._base_config = self._config # Setup the base config to be used by the boot procedure
		new_instance = XDriver.boot(chrome = self._browser_type == CHROME, opera = self._browser_type == OPERA, firefox = self._browser_type == FIREFOX, refs = {} if clear_refs else self._REFS , redirects = {} if clear_refs else self._REDIRECTS, retries = {} if clear_refs else self._RETRIES, proxy_config = None if delete_proxy_config or not self._config["internal_proxy"]["enabled"] else self._proxy._proxy_config)

		if not new_instance: raise XDriverException("Could not reboot browser.", caller_prefix = self._caller_prefix)
		self.__dict__.update(new_instance.__dict__) # Transparently restore XDriver reference with new one

	### Webdriver Overridden Methods ###
	''' Most of the times we want to be aware if the base domain is redirected somehwere else (e.g. a "t.co/askjd" URL might redirect to a totally differnt domain)
	'''
	def get(self, url, allow_redirections = False):
		if not url.startswith("http"): # Handle single domains without scheme
			url = "http://%s" % url
		self._last_url = url # Store the last URL that was explicitly visited. Might be needed if the driver hangs to restore state
		if not self._invoke(super(XDriver, self).get, url, max_retries = 1):
			return False # If it timeouts, return False
		if not allow_redirections:
			redirection_url = self.current_url()
			if URLUtils.get_main_domain(url) != URLUtils.get_main_domain(redirection_url):
				Logger.spit("%s redirected to: %s" % (url, redirection_url), warning = True, caller_prefix = self._caller_prefix)
				return False
		self.setup_page_scripts()
		self.store_reference_element(url)
		self.store_reference_element(self.current_url()) # also landing URL in case it differs from the passed URL; quite common

		return True

	def set_last_url(self, url): # Set the last known URL (i.e. to a location that we didn't explicitly `get`)
		self._last_url = url

	''' This is necessary since webdriver's `page_source` is @property defined and thus cannot be safely invoked
	'''
	def page_source(self):
		return self._invoke(self._page_source)
	def _page_source(self):
		return super(XDriver, self).page_source
	def rendered_source(self):
		try: return  "<html>%s</html>" % self.exec_script("return document.getElementsByTagName('html')[0].innerHTML")
		except Exception as ex: return ""

	''' This is necessary since webdriver's `current_url` is @property defined and thus cannot be safely invoked 
	'''
	def current_url(self):
		return self._invoke(self._current_url)
	def _current_url(self):
		return super(XDriver, self).current_url

	def current_window_handle(self):
		return self._invoke(self._current_window_handle)
	def _current_window_handle(self):
		return super(XDriver, self).current_window_handle

	def window_handles(self):
		return self._invoke(self._window_handles)
	def _window_handles(self):
		return super(XDriver, self).window_handles

	''' Try to switch to the given window
	'''
	def switch_to_window(self, window_handle):
		return self._invoke(self._switch_to_window, window_handle)
	def _switch_to_window(self, window_handle):
		# Default `switch_to.window` hangs in case there is an open alert, so we need a dummy op to trigger the alert handling
		# self.execute_script("return 2;")
		self.switch_to.window(window_handle)
		return True

	def switch_to_frame(self, iframe):
		return self._invoke(self._switch_to_frame, iframe)

	def _switch_to_frame(self, iframe):
		# self.execute_script("return 2;")
		self.switch_to.frame(iframe)

	''' Switch back to the default content
	'''
	def switch_to_default(self):
		return self._invoke(self._switch_to_default)
	def _switch_to_default(self):
		self.switch_to.window(self.window_handles[0])
		return True

	def switch_to_default_content(self):
		return self._invoke(self._switch_to_default_content)
	def _switch_to_default_content(self):
		self.switch_to.default_content()
		return True

	def exec_script(self, script):
		return self._invoke(super(XDriver, self).execute_script, script, max_retries = 3)

	''' Get and clear local/session storage
	'''
	def get_local_storage(self):
		try: return self._invoke(self.execute_script, "return get_local_storage();")
		except Exception as ex: return {}
	def get_session_storage(self):
		try: return self._invoke(self.execute_script, "return get_session_storage();")
		except Exception as ex: return {}

	def clear_local_storage(self):
		return self._invoke(self._clear_local_storage)
	def _clear_local_storage(self):
		self.execute_script("localStorage.clear();")
		return True

	def clear_session_storage(self):
		return self._invoke(self._clear_session_storage)
	def _clear_session_storage(self):
		self.execute_script("sessionStorage.clear();")
		return True

	def clear_storage(self):
		self.clear_local_storage()
		self.clear_session_storage()

	def get_cookies(self):
		return self._invoke(super(XDriver, self).get_cookies)

	def delete_cookie(self, cookie_name):
		return self._invoke(super(XDriver, self).delete_cookie, cookie_name)

	def delete_all_cookies(self):
		return self._invoke(super(XDriver, self).delete_all_cookies)

	def add_cookie(self, cookie):
		return self._invoke(super(XDriver, self).add_cookie, cookie)


	''' Find and return an element after the given timeout
	'''
	def find_element(self, by = By.ID, value = None, timeout = 0, visible = False, webelement = None):
		# This is necessary, because the expected condition below (implementing the timeout) recursively calls `find_element` and a stack overflow
		# occurs. Therefore, this ensures that the EC's calls will actually call the parent method
		if timeout == 0 and visible is False:
			# ret = self._invoke(super(XDriver, self).find_element, by = by, value = value) if webelement is None else self._invoke(webelement.find_element, by = by, value = value)
			ret = self._invoke(super(XDriver, self).find_element, by = by, value = value) if webelement is None else self._invoke(self._webelement_find_element_by, webelement, by = by, value = value)
		else:
			try:
				condition = EC.presence_of_element_located if not visible else EC.visibility_of_element_located
				ret = WebDriverWait(self, timeout).until(condition((by, value)))
			except TimeoutException:
				return None

		ref = id(ret)
		if ret:
			self._REFS[ref] = (self.find_element, (), {"by" : by, "value" : value, "timeout" : timeout, "visible" : visible, "webelement" : webelement})
		return ret

	def _webelement_find_element_by(self, element, by = By.ID, value = None):
		return element.find_element(by = by, value = value)
	
	''' Find and return all matching elements after the given timeout
	'''
	def find_elements(self, by = By.ID, value = None, timeout = 0, visible = False, webelement = None,*args, **kwargs):
		# We have to call this first b/c we need to simulate the given timeout. Essentially wait for at least one such element to appear
		if timeout > 0:
			self.find_element(by = by, value = value, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)
		# ret_elements = self._invoke(super(XDriver, self).find_elements, by = by, value = value, *args, **kwargs) if webelement is None else self._invoke(webelement.find_elements, by = by, value = value, *args, **kwargs)
		ret_elements = self._invoke(super(XDriver, self).find_elements, by = by, value = value, *args, **kwargs) if webelement is None else self._invoke(self._webelement_find_elements_by, webelement, by = by, value = value, webelement = webelement, *args, **kwargs)
		if ret_elements:
			to_remove = set()
			# Collect the returned elements' CSS selectors
			for el in ret_elements:
				try:
					el_css_selector = self.get_css_selector(el)
				except StaleElementReferenceException:
					to_remove.add(el)
					continue
				# Make sure the returned elements are robust against StaleElementReferenceExceptions by simulating a `find_element_by_css_selector`
				ref = id(el)
				if ref not in self._REFS: # If not already previously fetched
					self._REFS[ref] = (self.find_element, (), {"by" : By.CSS_SELECTOR, "value" : el_css_selector, "timeout" : 5, "visible" : False})

			for el in to_remove:
				ret_elements.remove(el)

		return ret_elements

	def _webelement_find_elements_by(self, element, by = By.ID, value = None, *args, **kwargs):
		return element.find_elements(by = by, value = value, *args, **kwargs)

	''' Wrapper `find_element(s)` methods.
	'''
	def find_element_by_id(self, id_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.ID, value = id_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_id(self, id_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.ID, value = id_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_name(self, name_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.NAME, value = name_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_name(self, name_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.NAME, value = name_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_class_name(self, class_name_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.CLASS_NAME, value = class_name_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_class_name(self, class_name_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.CLASS_NAME, value = class_name_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_xpath(self, xpath_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.XPATH, value = xpath_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_xpath(self, xpath_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.XPATH, value = xpath_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_css_selector(self, css_selector_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.CSS_SELECTOR, value = css_selector_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_css_selector(self, css_selector_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.CSS_SELECTOR, value = css_selector_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_link_text(self, link_text_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.LINK_TEXT, value = link_text_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_link_text(self, link_text_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.LINK_TEXT, value = link_text_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_tag_name(self, tag_name_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.TAG_NAME, value = tag_name_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_tag_name(self, tag_name_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.TAG_NAME, value = tag_name_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	def find_element_by_partial_link_text(self, partial_link_text_, timeout = 0, visible = False, webelement = None):
		return self.find_element(By.PARTIAL_LINK_TEXT, value = partial_link_text_, timeout = timeout, visible = visible, webelement = webelement)
	def find_elements_by_partial_link_text(self, partial_link_text_, timeout = 0, visible = False, webelement = None, *args, **kwargs):
		return self.find_elements(By.PARTIAL_LINK_TEXT, value = partial_link_text_, timeout = timeout, visible = visible, webelement = webelement, *args, **kwargs)

	### Auxiliary methods ###

	''' Check if current page has loaded or not
	'''
	def has_loaded(self, timeout = 0):
		end = time() + timeout
		while time() < end:
			if self._invoke(self.execute_script, "return document.readyState == \"complete\""):
				return True
			sleep(0.1) # let it breathe
		return False

	''' Check if the webdriver has been redirected after fetching the given URL, using the reference element stored at that time
	'''
	def is_redirected(self, url, timeout = 5):
		return self._invoke(self._is_redirected, url, timeout = timeout)

	def _is_redirected(self, url, timeout = 5):
		reference_element = self._REDIRECTS.get(url, None)
		if reference_element is None: # If an unknown URL is given, return True
			Logger.spit("Unknown URL in `is_redirected` (%s)" % url, warning = True, caller_prefix = self._caller_prefix)
			return True
		end = time() + timeout
		while time() < end:
			try:
				reference_element.text # dummy op to trigger the exception
			except StaleElementReferenceException as ex:
				return True
		return False

	def store_reference_element(self, url):
		# We directly use the parent class method, so the element will not be refetched when asked if stale,
		# since 'html' tags are always there and `is_stale` would always return True
		_redirection_element = super(XDriver, self).find_element_by_tag_name("html")
		self._REDIRECTS[url] = _redirection_element

	def wait_for_url_change(self, url, timeout = 5):
		end = time() + timeout
		while time() < end:
			current = self.current_url()
			if current != url:
				return True
		return False

	''' Given a web element try to identify whether it has become stale or not
	'''
	def is_stale(self, element, visible = False):
		Logger.set_warning_off()
		try:
			self.get_attribute(element, "id") # dummy operation to see if we can refetch the element or not
			stale = False
		except StaleElementReferenceException as eX:
			stale = True
		Logger.set_warning_on()
		return stale

	''' Move mouse over an element; triggers the 'mouseenter' DOM event # -- ReScan
	'''
	def move_to_element(self, element):
		return self._invoke(self._move_to_element, element, webelement = element)
	def _move_to_element(self, element):
		ActionChains(self).move_to_element(element).perform()
		return True

	''' Move mouse over an element and then away; triggers the 'mouseleave' DOM event # -- ReScan
	'''
	def move_away_from_element(self, element):
		return self._invoke(self._move_away_from_element, element, webelement = element)
	def _move_away_from_element(self, element):
		ActionChains(self).move_to_element(element).move_by_offset(100, 100).perform()
		return True

	''' Move cursor over an element; triggers the 'mousemove' DOM event # -- ReScan
	'''
	def move_over_element(self, element):
		return self._invoke(self._move_over_element, element, webelement = element)
	def _move_over_element(self, element):
		ActionChains(self).move_to_element(element).move_by_offset(1, 1).move_by_offset(-1, -1).perform()
		return True

	''' Simple click. Goes over the given element and clicks. 
	'''
	def click(self, element):
		return self._invoke(self._click, element, webelement = element)
	def _click(self, element):
		try:
			width, height = element.size["width"], element.size["height"]
			ActionChains(self).move_to_element(element).click().perform()
		except Exception as ex1:
			Logger.spit(stringify_exception(ex1), warning = True, caller_prefix = XDriver._caller_prefix)
			try: ActionChains(self).move_to_element(element).click().perform()
			except Exception as ex2:
				Logger.spit(stringify_exception(ex2), warning = True, caller_prefix = XDriver._caller_prefix)
				Logger.spit("Could not click element.. Falling back to JS click..", warning = True, caller_prefix = XDriver._caller_prefix)
				self.js_click(element) # Last resort
		return True

	def get_element_at_position(self, x, y):
		return self._invoke(self.execute_script, "return document.elementFromPoint(%s, %s)" % (x, y))

	''' Same as `click`, but more strict. The click MUST end up on the given element
	'''
	def exact_click(self, element):
		return self._invoke(self._exact_click, element, webelement = element)
	def _exact_click(self, element):
		element.click()
		return True

	''' Useful for invisible elements that we want to trigger their `onClick`. Also, since sometimes the element at hand is not the actual clickable,
		but rather a parent of the clickable, we might need to traverse and `js_click` its children'''
	def js_click(self, element, with_children = False):
		return self._invoke(self._js_click, element, with_children = with_children, webelement = element)
	def _js_click(self, element, with_children = False):
		sleep(2) # monkey fix for specific cases. let the clickable load its events (?)
		self.execute_script("arguments[0].click()", element)
		if with_children:
			try:
				children = self.find_elements_by_xpath(".//*", webelement = element)
				for child in children:
					self.execute_script("arguments[0].click()", child)
			except WebDriverException as ex: # If one of the clicks causes a redirection, we most likely found what we were looking for
				pass
		return True

	def double_click(self, element): # -- ReScan
		return self._invoke(self._double_click, element, webelement = element)
	def _double_click(self, element):
		ActionChains(self).move_to_element(element).double_click().perform()
		return True

	# Right click # -- ReScan
	def context_click(self, element):
		return self._invoke(self._context_click, element, webelement = element)
	def _context_click(self, element):
		ActionChains(self).move_to_element(element).context_click().perform()
		return True

	# Wheel click # -- ReScan
	def middle_click(self, element):
		return self._invoke(self._middle_click, element, webelement = element)
	def _middle_click(self, element):
		self.execute_script("var mouseWheelClick = new MouseEvent( \"click\", { \"button\": 1, \"which\": 1 }); arguments[0].dispatchEvent(mouseWheelClick)", element)
		return True

	''' Click and hold on the element; triggers the 'mousedown' DOM event # -- ReScan
	'''
	def mousedown(self, element):
		return self._invoke(self._mousedown, element, webelement = element)
	def _mousedown(self, element):
		ActionChains(self).move_to_element(element).click_and_hold().perform()
		return True

	''' Click and hold and then release the mouse on the element; triggers the 'mouseup' event # -- ReScan
	'''
	def mouseup(self, element):
		return self._invoke(self._mouseup, element, webelement = element)
	def _mouseup(self, element):
		ActionChains(self).move_to_element(element).click_and_hold().release().perform()
		return True

	def send_keys(self, element, keys):
		return self._invoke(self._send_keys, element, keys, webelement = element)
	def _send_keys(self, element, keys):
		element.send_keys(keys)
		return True

	def submit(self, element): # -- ReScan
		if self.get_tag(element) != "form": return False
		return self._invoke(self._submit, element, webelement = element)
	def _submit(self, element):
		# element.submit()
		self.execute_script("xdr_submit_form(arguments[0])", element)
		# self.execute_script("arguments[0].submit()", element)
		return True

	# Trigger the 'onsubmit' DOM event via locating and clicking the submit button
	# If that fails, fall back to default `submit` above # -- ReScan
	def onsubmit(self, element):
		return self.submit(element)
	def _onsubmit(self, element):
		try:
			submit_el = self.find_element_by_xpath(".//input[@type='submit']", webelement = element)
			ActionChains(self).move_to_element(submit_el).click().perform()
		except Exception as eX: self.submit(element)
		return True

	def reset(self, element):
		return self._invoke(self._reset, element, webelement = element)
	def _reset(self, element):
		self.execute_script("arguments[0].reset()", element)
		return True

	# Trigger the 'onreset' DOM event via locating and clicking the reset button
	# If that fails, fall back to default `reset` above # -- ReScan
	def onreset(self, element):
		return self._invoke(self._onreset, element, webelement = element)
	def _onreset(self, element):
		try:
			reset_el = self.find_element_by_xpath(".//input[@type='reset']", webelement = element)
			ActionChains(self).move_to_element(reset_el).click().perform()
		except Exception as eX: self.reset(element)
		return True

	# Trigger 'onfocus' and 'onfocusin' DOM events # -- ReScan
	def focus(self, element):
		return self._invoke(self._focus, element, webelement = element)
	def _focus(self, element):
		try: ActionChains(self).move_to_element(element).click().perform()
		except Exception as ex: self.execute_script("arguments[0].focus()", element) # Fallback to JS
		return True

	# Trigger 'onfocusout' DOM event # -- ReScan
	def focusout(self, element):
		return self._invoke(self._focusout, element, webelement = element)
	def _focusout(self, element):
		try: self.execute_script("arguments[0].focus(); arguments[0].blur()", element)
		except Exception as ex: ActionChains(self).move_to_element(element).click().move_by_offset(-2000, -2000).click().perform() # Click element to place focus, then click on upper left corner to remove focus
		return True

	# Trigger 'onblur' DOM event # -- ReScan
	def blur(self, element):
		return self._invoke(self._blur, element, webelement = element)
	def _blur(self, element):		
		try: self.execute_script("arguments[0].focus(); arguments[0].blur()", element)
		except Exception as ex: ActionChains(self).move_to_element(element).click().move_by_offset(-2000, -2000).click().perform() # Click element to place focus, then click on upper left corner to remove focus
		return True

	def setup_page_scripts(self):
		try: self._invoke(self._setup_page_scripts, max_retries = 0)
		except JavascriptException as ex:
			Logger.spit(stringify_exception(ex), warning = True, caller_prefix = XDriver._caller_prefix)
	def _setup_page_scripts(self):
		self.execute_script(self._config["xdriver"]["scripts_after_load"])

	''' Check if XDriver's JS lib has been setup, i.e. check if the test variable has been declared
	'''
	def is_js_setup(self):
		return self.exec_script("return typeof XDRIVER_LIB_SETUP !== 'undefined'")
	def is_js_after_load_setup(self):
		return self.exec_script("return typeof XDRIVER_AFTER_LOAD_LIB_SETUP !== 'undefined'")

	''' Returns True if the given WebElement appears to be on the top layer of the canvas
	'''
	def isOnTopLayer(self, element):
		return self._invoke(self.execute_script, "return onTopLayer(arguments[0]);", element, webelement = element)
	def is_displayed(self, element):
		try: return self._invoke(self._is_displayed, element, webelement = element) # TODO: For some reason stale element exception are not handled here. probably due to calling the method on the element itself
		except Exception as ex: return False
	def _is_displayed(self, element):
		return element.is_displayed()

	''' Return a list of all anchor's `href` attributes, that point to the same domain.
		If `strip_files` is True, then exclude links to misc files, e.g. js, css, png etc.
		If `remove_query` is set, then the query string will be removed by all URLs '''
	def get_internal_links(self, remove_query = False, strip_files = False):
		hrefs = self._invoke(self.execute_script, "return get_internal_links(%s, %s);" % ("true" if remove_query else "false", "true" if strip_files else "false"))
		return set(hrefs) # Remove duplicates

	def get_form_descriptions(self):
		fdescs = self._invoke(self.execute_script, "return get_form_descriptions();")
		return fdescs
	def get_iframes_src(self):
		iframes = self._invoke(self.execute_script, "return get_iframes_src();")
		return iframes

	''' Fill out the form (located by `css_selector`) via js, with the key-value pairs given in the `data` dict.
		If the form does not exit, it will be crated on the fly based on the given data, action and method. ''' # -- ReScan
	def create_and_fill_form_js(self, css_selector, data, action, method, filenames = None, create = False):
		try:
			if not filenames: filenames = {}
			return self._invoke(self.execute_script, "return create_and_fill_form(%s, %s, \"%s\", \"%s\", %s, %s);" % ("\""+css_selector+"\"" if css_selector else "null", json.dumps(data), action, method, json.dumps(filenames), "true" if create else "false"))
		except Exception as ex: raise ex

	''' Fill all inputs/textareas/select in the page. If not `data` is given, generate random values (or make random selection). Otherwise, use provided values and fill *only* those inputs. data is {"param_name" : "value", ...}
	''' # -- ReScan
	def fill_all_inputs(self, data = None):
		try: self.exec_script("return xdr_fill_all_inputs(%s)" % (json.dumps(data) if data else ""))
		except Exception as ex: Logger.spit("Exception in fill all inputs: %s" % stringify_exception(ex), debug = True, caller_prefix = XDriver._caller_prefix)

	def get_password_forms(self, *args, **kwargs):
		ret = self._invoke(self.execute_script, "return get_password_forms();")
		password_forms = []
		for form in ret:
			form, form_css_selector = form
			password_forms.append(form)
			self._REFS[id(form)] = (self.find_element, (), {"by" : By.CSS_SELECTOR, "value" : form_css_selector, "timeout" : 5, "visible" : False})
		return password_forms

	''' Returns a tuple of two lists with all login and registration forms -> (login_forms, reg_forms)
	'''
	def get_account_forms(self, login_only = False, signup_only = False, *args, **kwargs):
		''' When running in virtual or headless mode, the window is not fully maximized as in the real display.
			This causes the js code to misedntify account forms as not displayed, when they are and thus they are not returned
			The loop and `scroll_to` on all displayed forms of the page is necessary to avoid this. Not efficient but necessary. '''
		login_forms = []
		signup_forms = []
		displayed_forms = self.get_displayed_forms()
		displayed_forms.insert(0, None) # Dummy 1st element so we try to fetch any account forms without messing with the scroll
		for f in displayed_forms:
			if f:
				try: self.scroll_to(f)
				except: continue
			else:
				self.scroll_to_top()
			ret = self._invoke(self.execute_script, "return get_account_forms();")
			if not ret:
				continue
			for form in ret["login"]:
				form, form_css_selector = form[0], form[1]
				if form in login_forms or not self.is_displayed(form):
					continue
				login_forms.append(form)
				self._REFS[id(form)] = (self.find_element, (), {"by" : By.CSS_SELECTOR, "value" : form_css_selector, "timeout" : 5, "visible" : False})
			for form in ret["signup"]:
				form, form_css_selector = form[0], form[1]
				if form in signup_forms or not self.is_displayed(form):
					continue
				signup_forms.append(form)
				self._REFS[id(form)] = (self.find_element, (), {"by" : By.CSS_SELECTOR, "value" : form_css_selector, "timeout" : 5, "visible" : False})

			if (login_only and login_forms) or (signup_only and signup_forms) or (not login_only and not signup_only and login_forms and signup_forms):
				return (login_forms, signup_forms)

		return (login_forms, signup_forms)

	def get_displayed_forms(self):
		return self._invoke(self._get_displayed_forms)
	def _get_displayed_forms(self):
		forms = self.find_elements_by_tag_name("form")
		ret_forms = []
		for form in forms:
			try:
				if self.is_displayed(form):
					ret_forms.append(form)
			except StaleElementReferenceException as ex:
				continue
		return ret_forms

	def get_login_forms(self, *args, **kwargs):
		return self.get_account_forms(login_only = True, *args, **kwargs)[0]
	def get_signup_forms(self, *args, **kwargs):
		return self.get_account_forms(signup_only = True, *args, **kwargs)[1]

	# Fill the given form
	def fill_form(self, form, submit = False, required_only = False, override_rules = {}, translate = False):
		values = self._invoke(self._fill_form, form, submit = submit, required_only = required_only, override_rules = override_rules, translate = translate, webelement = form)
		return values
	def _fill_form(self, form, submit = False, required_only = False, override_rules = {}, translate = False):
		f = Form.Form(self, form)
		values = f.fill(submit = submit, required_only = required_only, override_rules = override_rules, translate = translate)
		return values
	def fill_and_submit(self, form, required_only = False, override_rules = {}, translate = False):
		return self.fill_form(form, submit = True, required_only = required_only, override_rules = override_rules, translate = translate)

	def get_form_labels(self, form):
		f = self._invoke(Form.Form, self, form, webelement = form) # `_invoke` it in case the form has become stale
		return f.get_labels() if form else []

	''' Element specfific auxiliary methods
	'''
	# Get an element's DOMPath (might not be unique)
	def get_dompath(self, element):
		try: dompath = self._invoke(self.execute_script, "return gPt(arguments[0]).toLowerCase();", element, webelement = element)
		except Exception as ex: raise # Debug debug Debug
		# Construct element's full dompath and substitute any namespace part of it (contains ':') with a wildcard (*)
		return "//html%s" % "/".join([part if ":" not in part else "*" for part in dompath.split("/")]) if dompath else dompath
	# Get an element's unique CSS selector; internally uses https://medv.io/finder/finder.js
	def get_css_selector(self, element):
		return self._invoke(self.execute_script, "return finder(arguments[0])", element, webelement = element)
	# Get element's outerHTML
	def get_element_src(self, element, full = False):
		src = self._invoke(self.execute_script, "return arguments[0].outerHTML;", element, webelement = element)
		if not full:
			return "%s>" % src.split(">")[0] if src else src
		return src
	# Get element's attributes as a dict
	def get_attributes(self, element):
		return self._invoke(self.execute_script, "return get_attributes(arguments[0]);", element, webelement = element)
	# Get element's attribute
	def get_attribute(self, element, attribute):
		# return self._invoke(element.get_attribute, attribute, webelement = element)
		return self._invoke(self._get_attribute, element, attribute, webelement = element)
	def _get_attribute(self, element, attribute):
		return element.get_attribute(attribute)

	def get_property(self, element, eproperty):
		return self._invoke(self._get_property, element, eproperty, webelement = element)
	def _get_property(self, element, eproperty):
		return element.get_property(eproperty)
	# Get an element's tag in lowercase
	def get_tag(self, element):
		return self._invoke(self.execute_script, "return arguments[0].tagName.toLowerCase()", element, webelement = element)
	# Check whether an element's tag matches the given tag
	def is_tag(self, element, tag):
		return self.get_tag(element) == tag.lower()
	# Get an element's type
	def get_type(self, element):
		try:
			etype = self._invoke(self.execute_script, "return arguments[0].type", element, webelement = element)
			etype = etype.lower() if etype else ""
		except Exception as ex:
			etype = self.get_attribute(element, "type")
		return etype.lower() if etype else ""
	# Check whether an element's type matches the given type
	def is_type(self, element, ctype):
		return self.get_type(element) == ctype.lower()
	# Check whether the given element is `required`
	def is_required(self, element):
		return self._invoke(self.execute_script, "return arguments[0].required", element, webelement = element)
	# Check whether the given element is a form input
	def is_form_input(self, element):
		tag = self.get_tag(element)
		etype = self.get_type(element)
		if (tag != "input" and tag != "textarea" and tag != "select") or etype == "submit" or etype == "hidden":
			return False
		return True

	# Get and set the given element's value
	def get_value(self, element):
		return self._invoke(self.execute_script, "return arguments[0].value", element, webelement = element)
	def set_value(self, element, value):
		self._invoke(self.execute_script, "arguments[0].value = '%s';" % value, element, webelement = element)
		return value

	# Mark the given element as `checked`
	def check_element(self, element):
		self._invoke(self.execute_script, "arguments[0].checked = true;", element, webelement = element)
	# Check if the given element is `checked`
	def is_checked(self, element):
		return self._invoke(self.execute_script, "return arguments[0].checked", element, webelement = element)

	# Select the given index, when given a `Select` webelement
	def set_selected_index(self, element, idx):
		self._invoke(self.execute_script, "arguments[0].selectedIndex = '%s';" % idx, element, webelement = element)

	def get_parent(self, element):
		return self._invoke(self.execute_script, "arguments[0].parentElement", element, webelement = element)
	def get_children(self, element):
		return self._invoke(self.execute_script, "arguments[0].children", element, webelement = element)

	def get_descendants(self, element):
		ret = self.find_elements_by_xpath(".//*", webelement = element)
		if ret:
			return [element for element in ret if element]
		return ret

	# Scroll element into view
	def scroll_to(self, element):
		ret = self._invoke(self.execute_script, "arguments[0].scrollIntoView(true);", element, webelement = element)

	# Scroll to top of the page
	def scroll_to_top(self):
		return self.exec_script("window.scrollTo(0, 0);")

	def scroll_to_bottom(self):
		return self.exec_script("window.scrollTo(0, document.body.scrollHeight);")

	# Get current page's URL scheme
	def get_scheme(self):
		return self._invoke(self.execute_script, "return window.location.protocol")

	''' Quite coarse grained method to determine if an element is or contains a (re)CAPTCHA. Used mainly for forms.
	'''
	def has_captcha(self, element):
		src = self.get_element_src(element, full = True)
		if re.search(Regexes.CAPTCHA, src, re.IGNORECASE):
			return True
		return False

	''' Check whether the current page contains a given regex in src
	'''
	def contains_in_src(self, pattern, exact = False):
		return self._contains_in(self.rendered_source(), pattern, exact = exact)

	''' Check whether the current page contains a given regex in its DISPLAYED text
	'''
	def contains_in_text(self, pattern, exact = False):
		body = self.find_element_by_tag_name("body")
		if not body:
			return False
		return self._contains_in(body.text, pattern, exact = exact)

	''' Check whether the current page contains any element (displayed or not) with the given pattern in its source
	'''
	def contains_element_with(self, pattern, tags = None, displayed = True, exact = False):
		elements = []
		if tags:
			for tag in tags:
				elements += self.find_elements_by_tag_name(tag)
		else:
			elements = self.find_elements_by_xpath("//body/*") # Not really useful

		for el in elements:
			if displayed and not self.is_displayed(el):
				continue
			if self._contains_in(self.get_element_src(el), pattern, exact = exact):
				return True
		return False

	def _contains_in(self, search_string, pattern, exact = False):
		if re.search(pattern, search_string, re.IGNORECASE if not exact else 0):
			return True
		return False

	def get_elements_by_class(self, class_name, tag = None):
		return self._invoke(self.execute_script, "return getElementsByXPath(arguments[0]);", "//%s[contains(@class, %s)]" % (tag if tag else "*", class_name))

	def get_third_party_scripts(self):
		return self._invoke(self._get_third_party_scripts)

	def _get_third_party_scripts(self):
		first_party_domain = URLUtils.get_main_domain(self.current_url())
		third_party_scripts = set()

		for s in self.find_elements_by_tag_name("script"):
			src = self.get_attribute(s, "src")
			if not src:
				continue
			src_domain = URLUtils.get_main_domain(src)
			if src_domain != first_party_domain:
				third_party_scripts.add(s)

		return third_party_scripts

	''' Configurable built-in crawler. Call `craw_init` with the desired arguments, use a `while crawl_next()` to execute the crawl and `crawl_exit` to restore the crawl state
	'''
	def crawl_init(self, starting_url, bfs = True, dfs = False, depth = 1, follow = [], nofollow = [], top = None, break_func = None, allow_fragments = True):
		if not bfs and not dfs:
			raise XDriverException("No crawl mode was selected", caller_prefix = self._caller_prefix)
		self._crawl_config = {
			"bfs" : bfs,
			"dfs" : dfs,
			"depth" : depth,
			"cur_depth" : 0,
			"follow" : follow,
			"nofollow" : nofollow,
			"top" : top,
			"base_domain" : URLUtils.get_main_domain(starting_url),
			"break_func" : break_func,
			"allow_fragments" : allow_fragments,
			"focused" : follow or nofollow,
			"state" : {0 : [starting_url]}, # key is depth, value is list of lists
			"visited" : set()
		}

	def _get_current_crawl_depth(self):
		if self._crawl_config["bfs"]:
			cur_depth = min(self._crawl_config["state"].keys()) # In BFS, we always get the minimum available depth
		elif self._crawl_config["dfs"]:
			cur_depth = max(self._crawl_config["state"].keys()) # In DFS, we always get the maximum available depth
		return cur_depth

	def _get_next_crawl_url(self):
		cur_depth = self._get_current_crawl_depth()
		# Remove next url from "tree"
		next_url = self._crawl_config["state"][cur_depth].pop(0)
		if not self._crawl_config["state"][cur_depth]: # If the current depth is empty, pop it
			self._crawl_config["state"].pop(cur_depth)

		return (next_url, cur_depth)

	''' All crawling logic is in here. See inline comments.
		When the next URL of the crawl is fetched, it is also returned. When the crawl is done, returns False. '''
	def crawl_next(self):
		if not self._crawl_config["state"]: # If all depths have been explored, return False so the caller knows the crawl finished
			return False
		
		next_url, cur_depth = self._get_next_crawl_url()

		while next_url in self._crawl_config["visited"] or (self._crawl_config["focused"] and cur_depth != 0 and (self._crawl_config["follow"] and not any([True if re.search(regex, next_url, re.IGNORECASE) else False for regex in self._crawl_config["follow"]]) or \
			   self._crawl_config["nofollow"] and any([True if re.search(regex, next_url, re.IGNORECASE) else False for regex in self._crawl_config["nofollow"]]))):
			if not self._crawl_config["state"]:
				return False
			next_url, cur_depth = self._get_next_crawl_url() # We initially did this recursively, but pages with A LOT of links caused a max recursion exception

		# In DFS mode ONLY, for unvisited URLs we need to traverse all stored URLs in higher layers so the crawl will be complete
		if self._crawl_config["dfs"]:
			for depth in sorted(self._crawl_config["state"].keys()): # Traverse keys (seen depths/layers) in asc order
				if depth >= cur_depth:
					break
				if next_url in self._crawl_config["state"][depth]:
					return self.crawl_next()
		
		if not self.get(next_url): # A redirection to a different domain occured, we don't want that
			return self.crawl_next()
		self._crawl_config["visited"].add(next_url)
		
		# Check if the final URL has been visited or store the final URL as well
		redirection_url = self.current_url()
		if redirection_url != next_url and redirection_url in self._crawl_config["visited"]:
			return self.crawl_next()
		if redirection_url != next_url:
			self._crawl_config["visited"].add(redirection_url)

		next_depth = cur_depth + 1
		if next_depth > self._crawl_config["depth"]: # If the next layer exceeds the crawl depth, don't store the next links
			return next_url
		links = self.get_internal_links()
		if not links: # No links? No dice
			return next_url

		if next_depth not in self._crawl_config["state"]:
			self._crawl_config["state"][next_depth] = []
		# Store the links in the order they were collected and the top X, if `top` was specified
		self._crawl_config["state"][next_depth] += links if not self._crawl_config["top"] else links[:self._crawl_config["top"]]
		return next_url

	def crawl_exit(self):
		self._crawl_config = {}


	''' Return elements with a registered event listener, separated in displayed and non-displayed (including their event) # -- ReScan
	'''
	def get_elements_with_events(self, filter_events = None):
		exclude_events = set([ev for ev in XDriver._event_triggers if ev not in filter_events]) if filter_events else set()
		exclude_tags = set(["body", "script", "link", "meta", "head", "title"])

		try: elements = self.exec_script("return catch_properties()")
		except Exception as ex:
			Logger.spit("Exception in catch_properties: %s" % stringify_exception(ex), debug = True, caller_prefix = self._caller_prefix)
			elements = []
		
		try: elements += self.exec_script("return added_events;")
		except Exception as ex: Logger.spit("Exception in added_events: %s" % stringify_exception(ex), debug = True, caller_prefix = self._caller_prefix)

		displayed = set([])
		not_displayed = set([])
		
		for el_description in elements:
			try:
				if el_description["tag"].lower() in exclude_tags or el_description["event"] in exclude_events or el_description["event"] not in XDriver._event_triggers: continue # Skip not interesting tags and events
			except Exception as ex:
				Logger.spit("Exception in event filtering: %s (%s, %s)" % (stringify_exception(ex), str(el_description["tag"]), str(el_description["event"])), debug = True, caller_prefix = self._caller_prefix)
				continue

			element = self.find_element_by_css_selector(el_description["addr"])
			if not element:
				Logger.spit("Event enabled element does not exist anymore: (%s %s)" % (el_description["event"], el_description["addr"]), debug = True, caller_prefix = self._caller_prefix)
				continue
			if type(element) is dict:
				Logger.spit("Event enabled element appears as dict: (%s %s). Skipping." % (el_description["event"], el_description["addr"]), debug = True, caller_prefix = self._caller_prefix)
				continue
			
			el_with_event = (element, el_description["event"], el_description["addr"])
			try:
				if self.is_displayed(element): displayed.add(el_with_event)
				else: not_displayed.add(el_with_event)
			except Exception as ex:
				raise
				continue

		return (list(displayed), list(not_displayed))

	def stub(self, element):
		pass

	# Trigger the 'onchange', 'oninput' and `compositionstart` DOM events # -- ReScan
	def onchange(self, element):
		return self._invoke(self._onchange, element, webelement = element)
	def _onchange(self, element): # -- ReScan
		value = "rand" # For all other than selects, simply send a value
		if self.get_tag(element) == "select": # For selects only
			self.click(element) # Click once to focus and open options menu
			self.click(element) # Click again to close menu
			value = Keys.DOWN
		self.send_keys(element, value)
		self.focusout(element) # onchange requires to move focus out of the element
		return True
	
	# Trigger the 'onsearch' DOM event # -- ReScan
	def onsearch(self, element):
		return self._invoke(self._onsearch, element, webelement = element)
	def _onsearch(self, element):
		value = "rand"
		self.send_keys(element, value)
		self.send_keys(element, Keys.ENTER)
		return True

	# Trigger the 'onselect' DOM event # -- ReScan
	def onselect(self, element):
		return self._invoke(self._onselect, element, webelement = element)
	def _onselect(self, element):
		ActionChains(self).move_to_element(element).double_click().perform() # Click element to place focus, then click on upper left corner to remove focus
		self.blur(element)
		return True

	''' Try to trigger the specified event on the given element # -- ReScan
	'''
	def trigger_event(self, element, event, css_selector = None):
		# TODO: cover more events as we find them

		if event not in XDriver._event_triggers:
			Logger.spit("Unsupported event: %s" % event, warning = True, caller_prefix = XDriver._caller_prefix)
			return False

		if not element and not css_selector: raise(XDriverException("trigger_event needs either a WebElement or a CSS selector to fetch the element."))
		if not element or type(element) != WebElement: element = self.find_element_by_css_selector(css_selector)
		if not element:
			Logger.spit("Could not find element for event triggering (%s)" % event, warning = True, caller_prefix = XDriver._caller_prefix)
			return False

		# Logger.spit("Triggering event [%s] for [%s]" % (event, self.get_attribute(element, "id")), debug = True, caller_prefix = XDriver._caller_prefix) # Debug
		return XDriver._event_triggers[event](self, element)

	''' Supported events and relevant operations # -- ReScan
	'''
	_event_triggers = {
		"click" : click, # click
		"contextmenu" : context_click, # Right click
		"show" : context_click, # Right click # Firefox only
		"dblclick" : double_click,
		"wheel" : stub, # TODO -- move to element and use scroll
		"mousedown" : mousedown,
		"mouseup" : mouseup,
		"mouseenter" : move_to_element,
		"mouseover" : move_to_element,
		"mousemove" : move_over_element,
		"mouseleave" : move_away_from_element,
		"mouseout" : move_away_from_element,
		"focus" : focus,
		"focusin" : focus,
		"focusout" : focusout,
		"blur" : blur,
		"change" : onchange,
		"input" : onchange,
		"compositionstart" : onchange,
		"search" : onsearch, # Chrome only
		"select" : onselect,
		"submit" : onsubmit,
		"reset" : onreset
	}

	for event in list(_event_triggers.keys()): # Fill in event counterparts starting with "on", e.g. onclick, onfocus etc.
		_event_triggers["on%s" % event] = _event_triggers[event]

	''' Return added elements that were recorded by the MutationObserver (./js/mutation.js)
		This will reset the recorded mutations and will start from scratch, unless `peek = True` is passed '''
	def get_mutations(self, peek = False): # -- ReScan
		peek = "true" if not peek else "false"
		return self.exec_script("dom_muts = recordedMutations.slice(); if(%s){recordedMutations = Array();}; attr_muts = attributeMutations.slice(); if(%s){attributeMutations = Array();}; return {'dom_mutations' : dom_muts, 'attribute_mutations' : attr_muts};" % (peek, peek))

	''' Return any XML HTTP requests that were triggered after an event was fired (or whenever). Kudos to jAk scripts for this.
		This will reset the recorded requests and will start from scratch, unless `peek = True` is passed  '''
	def get_async_requests(self, peek = False): # -- ReScan
		return self.exec_script("tmp = async_reqs.slice(); if(%s){async_reqs = Array();}; return tmp;" % ("true" if not peek else "false"))

	''' Simply allow or block XHRs using a global switch in jAk's lib
	'''
	def allow_xhr(self): # -- ReScan
		return self.exec_script("allow_async_requests = true;")
	def block_xhr(self): # -- ReScan
		return self.exec_script("allow_async_requests = false;")