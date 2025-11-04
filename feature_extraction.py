import re
from urllib.parse import urlparse
import tldextract

class FeatureExtractor:
    
    # Known legitimate domains (whitelist)
    LEGITIMATE_DOMAINS = {
        'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
        'wikipedia.org', 'twitter.com', 'instagram.com', 'linkedin.com',
        'microsoft.com', 'apple.com', 'netflix.com', 'reddit.com',
        'github.com', 'stackoverflow.com', 'yahoo.com', 'whatsapp.com',
        'zoom.us', 'ebay.com', 'paypal.com', 'office.com', 'live.com',
        'spotify.com', 'adobe.com', 'wordpress.com', 'godaddy.com'
    }
    
    # Suspicious keywords often used in phishing
    PHISHING_KEYWORDS = [
        'verify', 'account', 'update', 'confirm', 'login', 'signin',
        'banking', 'secure', 'ebayisapi', 'webscr', 'password', 'suspend',
        'restricted', 'verify', 'validation', 'unlock', 'restore'
    ]
    
    # Suspicious TLDs
    SUSPICIOUS_TLDS = [
        '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work',
        '.click', '.link', '.loan', '.download', '.racing', '.accountant'
    ]
    
    @staticmethod
    def extract_features(url):
        """Extract comprehensive features from URL"""
        features = {}
        
        try:
            # Parse URL
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
            
            # Basic URL components
            protocol = parsed.scheme
            domain = parsed.netloc
            path = parsed.path
            full_domain = f"{extracted.domain}.{extracted.suffix}"
            
            # ========== FEATURE 1: URL Length ==========
            features['url_length'] = len(url)
            
            # ========== FEATURE 2: Domain Length ==========
            features['domain_length'] = len(domain)
            
            # ========== FEATURE 3: Path Length ==========
            features['path_length'] = len(path)
            
            # ========== FEATURE 4: HTTPS Check ==========
            features['has_https'] = 1 if protocol == 'https' else 0
            
            # ========== FEATURE 5: Check if IP Address ==========
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            features['has_ip'] = 1 if re.search(ip_pattern, domain) else 0
            
            # ========== FEATURE 6: Number of Dots in Domain ==========
            features['dot_count'] = domain.count('.')
            
            # ========== FEATURE 7: Number of Subdomains ==========
            features['subdomain_count'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
            
            # ========== FEATURE 8: Number of Hyphens ==========
            features['hyphen_count'] = domain.count('-')
            
            # ========== FEATURE 9: Number of Underscores ==========
            features['underscore_count'] = domain.count('_')
            
            # ========== FEATURE 10: Number of Slashes ==========
            features['slash_count'] = url.count('/')
            
            # ========== FEATURE 11: Number of Question Marks ==========
            features['question_count'] = url.count('?')
            
            # ========== FEATURE 12: Number of Equal Signs ==========
            features['equal_count'] = url.count('=')
            
            # ========== FEATURE 13: Number of At Symbols ==========
            features['at_count'] = url.count('@')
            
            # ========== FEATURE 14: Number of Ampersands ==========
            features['ampersand_count'] = url.count('&')
            
            # ========== FEATURE 15: Number of Percent Signs ==========
            features['percent_count'] = url.count('%')
            
            # ========== FEATURE 16: Number of Digits in URL ==========
            features['digit_count'] = sum(c.isdigit() for c in url)
            
            # ========== FEATURE 17: Number of Letters in URL ==========
            features['letter_count'] = sum(c.isalpha() for c in url)
            
            # ========== FEATURE 18: Digit to Letter Ratio ==========
            if features['letter_count'] > 0:
                features['digit_letter_ratio'] = features['digit_count'] / features['letter_count']
            else:
                features['digit_letter_ratio'] = 0
            
            # ========== FEATURE 19: Suspicious TLD ==========
            features['suspicious_tld'] = 1 if any(url.endswith(tld) for tld in FeatureExtractor.SUSPICIOUS_TLDS) else 0
            
            # ========== FEATURE 20: Known Legitimate Domain ==========
            features['is_known_domain'] = 1 if full_domain in FeatureExtractor.LEGITIMATE_DOMAINS else 0
            
            # ========== FEATURE 21: Has Phishing Keywords ==========
            url_lower = url.lower()
            features['phishing_keyword_count'] = sum(1 for keyword in FeatureExtractor.PHISHING_KEYWORDS if keyword in url_lower)
            
            # ========== FEATURE 22: Shortened URL Service ==========
            shortening_services = ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'ow.ly', 'buff.ly', 'adf.ly']
            features['is_shortened'] = 1 if any(service in domain for service in shortening_services) else 0
            
            # ========== FEATURE 23: Contains Port Number ==========
            features['has_port'] = 1 if ':' in domain and any(c.isdigit() for c in domain.split(':')[-1]) else 0
            
            # ========== FEATURE 24: Entropy of URL ==========
            features['url_entropy'] = FeatureExtractor._calculate_entropy(url)
            
            # ========== FEATURE 25: Domain Entropy ==========
            features['domain_entropy'] = FeatureExtractor._calculate_entropy(domain)
            
            # ========== FEATURE 26: Contains Double Slash in Path ==========
            features['double_slash_in_path'] = 1 if '//' in path else 0
            
            # ========== FEATURE 27: Prefix/Suffix with Hyphen ==========
            features['prefix_suffix_hyphen'] = 1 if '-' in extracted.domain else 0
            
            # ========== FEATURE 28: Special Character Count ==========
            special_chars = r'[!#$%^&*(),?":{}|<>]'
            features['special_char_count'] = len(re.findall(special_chars, url))
            
            # ========== FEATURE 29: Contains Brand Name Misspelling ==========
            brand_names = ['google', 'facebook', 'amazon', 'paypal', 'microsoft', 'apple', 'netflix']
            features['brand_misspelling'] = 0
            for brand in brand_names:
                # Check for common misspellings (e.g., g00gle, fac3book)
                if brand not in domain.lower() and any(char.isdigit() for char in domain.lower()) and brand[:3] in domain.lower():
                    features['brand_misspelling'] = 1
                    break
            
            # ========== FEATURE 30: Domain is Pure Numbers ==========
            domain_name_only = extracted.domain
            features['domain_is_numbers'] = 1 if domain_name_only.isdigit() else 0
            
        except Exception as e:
            print(f"Error extracting features: {e}")
            # Return default features if parsing fails
            return {
                'url_length': 0, 'domain_length': 0, 'path_length': 0,
                'has_https': 0, 'has_ip': 0, 'dot_count': 0,
                'subdomain_count': 0, 'hyphen_count': 0, 'underscore_count': 0,
                'slash_count': 0, 'question_count': 0, 'equal_count': 0,
                'at_count': 0, 'ampersand_count': 0, 'percent_count': 0,
                'digit_count': 0, 'letter_count': 0, 'digit_letter_ratio': 0,
                'suspicious_tld': 0, 'is_known_domain': 0, 'phishing_keyword_count': 0,
                'is_shortened': 0, 'has_port': 0, 'url_entropy': 0,
                'domain_entropy': 0, 'double_slash_in_path': 0,
                'prefix_suffix_hyphen': 0, 'special_char_count': 0,
                'brand_misspelling': 0, 'domain_is_numbers': 0
            }
        
        return features
    
    @staticmethod
    def _calculate_entropy(text):
        """Calculate Shannon entropy of text"""
        if not text:
            return 0
        
        from collections import Counter
        import math
        
        # Count character frequencies
        counter = Counter(text)
        length = len(text)
        
        # Calculate entropy
        entropy = 0
        for count in counter.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return round(entropy, 4)
    
    @staticmethod
    def get_feature_names():
        """Return feature names in correct order"""
        return [
            'url_length', 'domain_length', 'path_length', 'has_https',
            'has_ip', 'dot_count', 'subdomain_count', 'hyphen_count',
            'underscore_count', 'slash_count', 'question_count', 'equal_count',
            'at_count', 'ampersand_count', 'percent_count', 'digit_count',
            'letter_count', 'digit_letter_ratio', 'suspicious_tld',
            'is_known_domain', 'phishing_keyword_count', 'is_shortened',
            'has_port', 'url_entropy', 'domain_entropy', 'double_slash_in_path',
            'prefix_suffix_hyphen', 'special_char_count', 'brand_misspelling',
            'domain_is_numbers'
        ]